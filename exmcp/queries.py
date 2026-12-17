# Modified for mail-mcp.
"""只读查询 —— 收件箱/发件箱/搜索/日历/按人聚合/按时间段聚合。

所有函数只调用 exchangelib 的读取接口(`.filter()` / `.all()` / `.order_by()`)。
写操作在这一层根本不存在,即便存在也会被 transport 层闸门拦掉。
"""

from __future__ import annotations

from datetime import date, datetime
from typing import Any, Iterable, Iterator

from . import redact
from .client import (
    ExchangeError,
    default_window,
    ensure_aware,
    fmt_dt,
    folder_label,
    parse_dt,
    parse_dt_end,
    resolve_folder,
    resolve_window,
)

#: 邮件正文预览截断长度
PREVIEW_LEN = 400
# CalendarView 不支持服务端翻页。最多展示前 500 条，额外取一条判断是否截断。
CALENDAR_SCAN_LIMIT = 500


# ---------------------------------------------------------------- 人/地址匹配
#
# EWS 字段过滤的约束:
#
#   可用:
#     sender__icontains        —— 匹配**邮箱地址**(如 user@example.com)
#     display_to__icontains    —— 匹配**完整显示名**
#     display_cc__icontains    —— 同上
#     subject__icontains / body__icontains
#
#   不可用:
#     to_recipients__*         —— EWS 直接拒绝:
#                                 ValueError: EWS does not support filtering on field 'to_recipients'
#     *_email_address / *_email / *_display_name
#                              —— InvalidField: Unknown field path
#                                 (那些是 exchangelib 的 Python 侧别名,不是 EWS 属性路径)
#
#   显示名可能只含邮箱本地部分，所以同时匹配全地址和 @ 前的部分。


def _addr_terms(value: str) -> list[str]:
    """把一个地址/姓名变成若干可用于 icontains 的匹配词。

    邮箱 -> [全地址, 本地部分];  普通姓名 -> [原名]
    这样既能在 sender(全地址)命中,也能在 display_to(显示名含前缀)命中。
    """
    v = (value or "").strip()
    if not v:
        return []
    if "@" in v:
        local = v.split("@", 1)[0]
        return [v, local] if local and local != v else [v]
    return [v]


def _mailbox_q(terms: list[str]) -> Any:
    """构造「某人与这封邮件相关」的 EWS 过滤条件。

    只覆盖 EWS 真正支持的字段 —— 见上方约束说明。
    返回 None 表示没有任何可用条件。
    """
    from exchangelib import Q

    q = None
    for t in terms:
        if not t:
            continue
        cond = (
            Q(sender__icontains=t)
            | Q(display_to__icontains=t)
            | Q(display_cc__icontains=t)
        )
        q = cond if q is None else (q | cond)
    return q


# ---------------------------------------------------------------- 序列化


def conv_id(o: Any) -> str | None:
    """ConversationId -> 纯 id 字符串。

    `str(ConversationId(...))` 会得到 `ConversationId(id='AAQk...')` 这种 repr,
    既难看又不好用于后续匹配。内层 `.id` 才是真值。
    """
    if o is None:
        return None
    inner = getattr(o, "id", None)
    if isinstance(inner, str) and inner:
        return inner
    return safe(o)


def safe(v: Any) -> Any:
    """把 exchangelib 的对象转成 JSON 可序列化的值。"""
    if v is None or isinstance(v, (bool, int, float, str)):
        return v
    if isinstance(v, dict):
        return {str(k): safe(x) for k, x in v.items()}
    if isinstance(v, (list, tuple, set)):
        return [safe(x) for x in v]
    # 常见标量包装:走 str() 最稳(ConversationId / ItemId / EWSDateTime 等)
    try:
        return str(v)
    except Exception:
        return None


def _addr(o: Any) -> dict[str, Any] | None:
    # 日历 Attendee 的地址位于 .mailbox；邮件收件人本身就是 Mailbox。
    o = getattr(o, "mailbox", o)
    if o is None:
        return None
    return {
        "name": getattr(o, "name", None) or None,
        "email": getattr(o, "email_address", None) or None,
    }


def _addr_list(v: Any) -> list[dict[str, Any]]:
    if not v:
        return []
    out = []
    for o in v:
        a = _addr(o)
        if a and (a["email"] or a["name"]):
            out.append(a)
    return out


def _summary(item: Any, length: int) -> dict[str, Any]:
    """邮件和日程共用的正文出口。密件不访问正文属性。"""
    confidential = redact.is_confidential(item.subject)
    body = None if confidential else getattr(item, "text_body", None)
    return {
        "subject": item.subject or "(无主题)",
        "is_confidential": confidential,
        "preview": body[:length] if body else None,
    }


def msg_brief(m: Any, preview_len: int = PREVIEW_LEN) -> dict[str, Any]:
    """邮件摘要。密件不返回正文。"""
    return {
        "id": safe(getattr(m, "id", None)),
        **_summary(m, preview_len),
        "sender": _addr(getattr(m, "sender", None)),
        "from_": _addr(getattr(m, "author", None)),
        "to": _addr_list(getattr(m, "to_recipients", None)),
        "cc": _addr_list(getattr(m, "cc_recipients", None)),
        "received": fmt_dt(getattr(m, "datetime_received", None)),
        "sent": fmt_dt(getattr(m, "datetime_sent", None)),
        "is_read": getattr(m, "is_read", None),
        "importance": str(getattr(m, "importance", "") or "") or None,
        "has_attachments": getattr(m, "has_attachments", None),
        "conversation_id": conv_id(getattr(m, "conversation_id", None)),
    }


def _event_time(value: date | None) -> str | None:
    # exchangelib 用 EWSDate 表示全天事件，不要把它当作带时区的 datetime。
    if isinstance(value, date) and not isinstance(value, datetime):
        return value.isoformat()
    return fmt_dt(value)


def event_brief(e: Any) -> dict[str, Any]:
    """日历事件摘要。"""
    return {
        "id": safe(getattr(e, "id", None)),
        **_summary(e, PREVIEW_LEN),
        "start": _event_time(getattr(e, "start", None)),
        "end": _event_time(getattr(e, "end", None)),
        "is_all_day": getattr(e, "is_all_day", None),
        "location": getattr(e, "location", None) or None,
        "organizer": _addr(getattr(e, "organizer", None)),
        "required_attendees": _addr_list(getattr(e, "required_attendees", None)),
        "optional_attendees": _addr_list(getattr(e, "optional_attendees", None)),
        "my_response": str(getattr(e, "my_response_type", "") or "") or None,
        "is_cancelled": getattr(e, "is_cancelled", None),
        "is_recurring": bool(getattr(e, "is_recurring", None) or getattr(e, "recurrence", None)),
    }


def _checked(items: Iterable[Any]) -> Iterator[Any]:
    # exchangelib 可能在结果流里逐条返回异常。保留原类型供上层区分认证失败。
    for item in items:
        if isinstance(item, Exception):
            raise item
        yield item


def _page(qs: Any, limit: int, offset: int = 0) -> list[Any]:
    """QuerySet 切片返回不可再次切片的迭代器，因此一次传入起止位置。"""
    if limit < 0 or offset < 0:
        raise ExchangeError("分页参数不能为负数。")
    return list(_checked(qs[offset : offset + limit])) if limit else []


# ---------------------------------------------------------------- 邮件


def list_inbox(
    account: Any, limit: int = 50, offset: int = 0, unread_only: bool = False
) -> dict[str, Any]:
    """收件箱。按接收时间倒序。"""
    folder = account.inbox
    qs = folder.filter(is_read=False) if unread_only else folder.all()
    items = _page(qs.order_by("-datetime_received"), limit, offset)
    return {
        "folder": folder_label(folder),
        "count": len(items),
        "offset": offset,
        "limit": limit,
        "unread_only": unread_only,
        "items": [msg_brief(m) for m in items],
    }


def list_sent(
    account: Any, limit: int = 50, offset: int = 0
) -> dict[str, Any]:
    """发件箱(已发送邮件)。按发送时间倒序。"""
    folder = account.sent
    items = _page(folder.all().order_by("-datetime_sent"), limit, offset)
    return {
        "folder": folder_label(folder),
        "count": len(items),
        "offset": offset,
        "limit": limit,
        "items": [msg_brief(m) for m in items],
    }


def list_folder(
    account: Any, folder_name: str, limit: int = 50, offset: int = 0
) -> dict[str, Any]:
    """按名称读取任意邮件文件夹。"""
    folder = resolve_folder(account, folder_name, "inbox")
    items = _page(folder.all().order_by("-datetime_received"), limit, offset)
    return {
        "folder": folder_label(folder),
        "count": len(items),
        "offset": offset,
        "limit": limit,
        "items": [msg_brief(m) for m in items],
    }


def list_folders(account: Any) -> dict[str, Any]:
    """列出可读的邮件文件夹(只列,不建不删)。"""
    out = []
    for f in _checked(account.root.walk()):
        # Inbox、SentItems 等标准文件夹不叫 Folder；按邮件容器类别判断。
        if getattr(f, "folder_class", None) not in (None, "IPF.Note"):
            continue
        out.append({
            "name": f.name,
            "absolute": f.absolute,
            "total_count": getattr(f, "total_count", None),
            "unread_count": getattr(f, "unread_count", None),
        })
    return {"count": len(out), "folders": out}


def search_mail(
    account: Any,
    keyword: str | None = None,
    sender: str | None = None,
    recipient: str | None = None,
    since: str | None = None,
    until: str | None = None,
    folder_name: str | None = None,
    limit: int = 50,
    offset: int = 0,
    unread_only: bool = False,
) -> dict[str, Any]:
    """跨文件夹或指定文件夹搜索邮件。

    关键词走 EWS 的全文(Subject/Body)匹配;发件人/收件人走地址匹配;
    时间窗过滤 datetime_received。
    """
    from exchangelib import Q
    folders: list[Any]
    if folder_name:
        folders = [resolve_folder(account, folder_name, "inbox")]
    else:
        folders = [account.inbox, account.sent]

    start = ensure_aware(parse_dt(since))
    end = ensure_aware(parse_dt_end(until))
    if start is None and end is None and not (keyword or sender or recipient):
        # 无任何条件时给个默认窗口,防止全量拉取
        start, _now = default_window(30)

    collected: list[tuple[datetime, Any, str]] = []
    for folder in folders:
        q = None
        if keyword:
            q = Q(subject__icontains=keyword) | Q(body__icontains=keyword)
        if sender:
            sq = _mailbox_q(_addr_terms(sender))
            q = sq if q is None else (q & sq)
        if recipient:
            # 用户给的收件人串可能对应「显示名」而非「地址」,
            # display_to/display_cc 对它都能命中 —— 与 sender 用同一套字段。
            rq = _mailbox_q(_addr_terms(recipient))
            q = rq if q is None else (q & rq)
        if start is not None:
            tq = Q(datetime_received__gte=start)
            q = tq if q is None else (q & tq)
        if end is not None:
            tq = Q(datetime_received__lte=end)
            q = tq if q is None else (q & tq)
        if unread_only:
            q = Q(is_read=False) if q is None else (q & Q(is_read=False))

        qs = folder.filter(q) if q is not None else folder.all()
        # 多取一些再全局排序,保证跨文件夹合并后顺序正确
        for m in _page(qs.order_by("-datetime_received"), limit + offset, 0):
            dt = getattr(m, "datetime_received", None) or getattr(
                m, "datetime_sent", None
            )
            collected.append((dt, m, folder_label(folder)))

    collected.sort(key=lambda t: (t[0] is not None, t[0]), reverse=True)
    window = collected[offset : offset + limit]

    return {
        "criteria": {
            "keyword": keyword,
            "sender": sender,
            "recipient": recipient,
            "since": fmt_dt(start),
            "until": fmt_dt(end),
            "folder": folder_name,
            "unread_only": unread_only,
        },
        "count": len(window),
        "offset": offset,
        "limit": limit,
        "items": [{**msg_brief(m), "folder": fl} for _dt, m, fl in window],
    }


# ---------------------------------------------------------------- 日历


def _calendar_page(
    calendar: Any, start: datetime, end: datetime, limit: int, offset: int = 0
) -> tuple[list[Any], bool]:
    """CalendarView 展开周期事件且包含跨天事件；不支持服务端 offset。"""
    if limit < 0 or offset < 0:
        raise ExchangeError("分页参数不能为负数。")
    if offset >= CALENDAR_SCAN_LIMIT:
        raise ExchangeError(f"日历仅扫描时间窗内前 {CALENDAR_SCAN_LIMIT} 条，请缩小时间范围。")
    if not limit:
        return [], False
    size = min(offset + limit, CALENDAR_SCAN_LIMIT)
    view = calendar.view(start=start, end=end, max_items=size + 1)
    items = _page(view, size + 1)
    # 混合全天日期和普通时间，不能直接比较 EWSDate 与 EWSDateTime。
    items.sort(key=lambda e: _event_time(e.start) or "")
    return items[offset:size], len(items) > size


def list_calendar(
    account: Any,
    since: str | None = None,
    until: str | None = None,
    days: int = 7,
    limit: int = 50,
    offset: int = 0,
) -> dict[str, Any]:
    """时间窗内的日历事件。"""
    start, end = resolve_window(since, until, days)
    items, truncated = _calendar_page(account.calendar, start, end, limit, offset)

    return {
        "calendar": folder_label(account.calendar),
        "since": fmt_dt(start),
        "until": fmt_dt(end),
        "count": len(items),
        "offset": offset,
        "limit": limit,
        "truncated": truncated,
        "calendar_truncated": truncated,
        "calendar_scan_limit": CALENDAR_SCAN_LIMIT,
        "items": [event_brief(e) for e in items],
    }


# ---------------------------------------------------------------- 聚合


def _person_addresses(account: Any, person: str) -> set[str]:
    """从 GAL 解析地址。仅当目录确实没有匹配项时，退回原文匹配。"""
    from exchangelib.errors import ErrorNameResolutionNoResults
    from exchangelib.services import ResolveNames

    person = (person or "").strip()
    if not person:
        raise ExchangeError("请提供姓名或邮件地址。")
    found: set[str] = set()
    try:
        res = ResolveNames(protocol=account.protocol).call(
            unresolved_entries=[person], search_scope="ActiveDirectory"
        )
        for mb in _checked(res):
            addr = getattr(mb, "email_address", None)
            if addr:
                found.add(addr.lower())
    except ErrorNameResolutionNoResults:
        pass
    except Exception as exc:
        audit_resolve_failure(exc)
        raise
    if not found and "@" in person:
        found.add(person.lower())
    return found


def audit_resolve_failure(e: Exception) -> None:
    """只记录事件类型，不记录姓名、邮箱或服务端返回的错误详情。"""
    from .paths import audit

    audit("resolve_names_failed")


def _window_mail(
    account: Any, start: datetime, end: datetime, limit: int, extra: Any = None
) -> tuple[list[Any], bool]:
    from exchangelib import Q

    if limit < 0:
        raise ExchangeError("邮件上限不能为负数。")
    if not limit:
        return [], False
    q = Q(datetime_received__gte=start) & Q(datetime_received__lte=end)
    if extra is not None:
        q &= extra
    mails = []
    for folder in (account.inbox, account.sent):
        mails.extend(_page(folder.filter(q).order_by("-datetime_received"), limit + 1))
    mails.sort(key=lambda m: getattr(m, "datetime_received", None)
               or getattr(m, "datetime_sent", None)
               or datetime.min.replace(tzinfo=start.tzinfo), reverse=True)
    return mails[:limit], len(mails) > limit


def person_timeline(
    account: Any,
    person: str,
    since: str | None = None,
    until: str | None = None,
    days: int = 30,
    mail_limit: int = 30,
    event_limit: int = 30,
) -> dict[str, Any]:
    """按人聚合:与其相关的邮件 + 日程,合并成一条时间线。

    "相关"= 该人出现在发件人、收件人或抄送;日程 = 其为主持人或参与者。
    """
    start, end = resolve_window(since, until, days)

    addrs = _person_addresses(account, person)

    # 匹配词:解析出的地址各自的「全地址 + 本地部分」,再加上用户原串
    # (原串可能是中文显示名 —— display_to/display_cc 能命中)
    match_terms: list[str] = []
    for a in sorted(addrs):
        match_terms.extend(_addr_terms(a))
    raw = (person or "").strip()
    if raw and raw not in match_terms:
        match_terms.append(raw)
    # 去重保序
    seen: set[str] = set()
    match_terms = [t for t in match_terms if not (t in seen or seen.add(t))]

    mails, mail_truncated = _window_mail(account, start, end, mail_limit, _mailbox_q(match_terms))

    events: list[Any] = []
    calendar_truncated = False
    if event_limit < 0:
        raise ExchangeError("日历上限不能为负数。")
    if event_limit:
        candidates, calendar_truncated = _calendar_page(account.calendar, start, end, CALENDAR_SCAN_LIMIT)
        for e in candidates:
            people = _addr_list([getattr(e, "organizer", None)])
            people.extend(_addr_list(getattr(e, "required_attendees", None)))
            people.extend(_addr_list(getattr(e, "optional_attendees", None)))
            hay = " ".join(v for p in people for v in p.values() if v).casefold()
            if any(t.casefold() in hay for t in match_terms):
                if len(events) >= event_limit:
                    calendar_truncated = True
                    break
                events.append(e)

    timeline = []
    for m in mails:
        timeline.append({
            "kind": "mail",
            "at": fmt_dt(getattr(m, "datetime_received", None)
                         or getattr(m, "datetime_sent", None)),
            **msg_brief(m),
        })
    for e in events:
        timeline.append({"kind": "event", "at": _event_time(getattr(e, "start", None)),
                         **event_brief(e)})
    timeline.sort(key=lambda x: x.get("at") or "", reverse=True)

    return {
        "person": person,
        "resolved_addresses": sorted(addrs),
        "since": fmt_dt(start),
        "until": fmt_dt(end),
        "mail_count": len(mails),
        "event_count": len(events),
        "truncated": mail_truncated or calendar_truncated,
        "mail_truncated": mail_truncated,
        "calendar_truncated": calendar_truncated,
        "calendar_scan_limit": CALENDAR_SCAN_LIMIT,
        "timeline": timeline,
    }


def timespan_digest(
    account: Any,
    since: str | None = None,
    until: str | None = None,
    days: int = 7,
    mail_limit: int = 50,
    event_limit: int = 50,
) -> dict[str, Any]:
    """按时间段聚合:窗口内全部邮件 + 日程的合并时间线,附按天分布。"""
    start, end = resolve_window(since, until, days)
    mails, mail_truncated = _window_mail(account, start, end, mail_limit)
    events, calendar_truncated = (
        _calendar_page(account.calendar, start, end, event_limit) if event_limit else ([], False)
    )

    per_day: dict[str, dict[str, int]] = {}
    for m in mails:
        d = getattr(m, "datetime_received", None)
        if d:
            key = fmt_dt(d)[:10]
            per_day.setdefault(key, {"mail": 0, "event": 0})["mail"] += 1
    for e in events:
        s = getattr(e, "start", None)
        if s:
            key = _event_time(s)[:10]
            per_day.setdefault(key, {"mail": 0, "event": 0})["event"] += 1

    timeline = [
        {"kind": "mail", "at": fmt_dt(getattr(m, "datetime_received", None)),
         **msg_brief(m)}
        for m in mails
    ] + [
        {"kind": "event", "at": _event_time(getattr(e, "start", None)), **event_brief(e)}
        for e in events
    ]
    timeline.sort(key=lambda x: x.get("at") or "", reverse=True)

    return {
        "since": fmt_dt(start),
        "until": fmt_dt(end),
        "mail_count": len(mails),
        "event_count": len(events),
        "truncated": mail_truncated or calendar_truncated,
        "mail_truncated": mail_truncated,
        "calendar_truncated": calendar_truncated,
        "calendar_scan_limit": CALENDAR_SCAN_LIMIT,
        "per_day": dict(sorted(per_day.items())),
        "timeline": timeline,
    }


def get_message(account: Any, message_id: str, body_len: int = 4000) -> dict[str, Any]:
    """按 ID 取单封邮件，不标为已读；附件只返回元数据。"""
    from exchangelib import ItemId

    items = account.fetch(ids=[ItemId(id=message_id, changekey=None)], only_fields=None)
    m = next(_checked(items), None)
    if m is None:
        raise ExchangeError("未找到邮件，可能已移动或删除，请重新查询获取邮件 ID。")
    d = msg_brief(m, preview_len=body_len)

    if d["is_confidential"]:
        d["body"] = None
        d["body_withheld"] = "主题命中密件规则，正文不予返回"
    else:
        d["body"] = d["preview"] or ""
        d["body_withheld"] = None

    # 附件:只元数据。内容字段(content)从不读取。
    d["attachments"] = [
        redact.attachment_brief(a)
        for a in (getattr(m, "attachments", None) or [])
    ]
    return d
