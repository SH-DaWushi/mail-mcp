# Modified for mail-mcp.
"""EWS 传输层只读闸门。

仅包装 exchangelib 的会话，不修改全局 requests 行为。允许 GET/HEAD/OPTIONS，
对 POST 解析 XML，仅允许已登记的 EWS 读取和 Autodiscover 请求。
"""

from __future__ import annotations

import logging
import xml.etree.ElementTree as ET
from typing import Any

# ------------------------------------------------------------------ 判据

#: 永远不允许的 HTTP 动词
FORBIDDEN_METHODS = frozenset({"PUT", "PATCH", "DELETE", "TRACE", "CONNECT"})

#: EWS 允许的操作(全部为读取语义)。
#: 白名单制 —— 不在表里的一律拒绝,新增读取能力必须显式登记。
#:
#: 刻意不收的读取类操作:
#:   ExportItems            —— 批量导出邮箱内容的原语,本工具从不调用;
#:                             收进来只是徒增外泄面,故排除。
#:   SendNotification       —— 客户端→服务端的拉取订阅通知,非读取。
ALLOWED_EWS_OPERATIONS = frozenset(
    {
        # 服务/发现
        "Autodiscover",
        "GetServiceConfiguration",
        # Autodiscover SOAP(.svc)协议的三件套。exchangelib 5.6 只用
        # GetUserSettings,另两个是同一协议的标准只读操作 —— 一并登记,
        # 免得换版本/换服务器时连接莫名失败。
        # (请求根元素是 `{操作名}RequestMessage`,解析阶段会剥后缀。)
        "GetUserSettings",
        "GetDomainSettings",
        "GetFederationInformation",
        "GetServerTimeZones",
        "ConvertId",
        # 目录/人员(ResolveNames 与 FindPeople 支撑 person_timeline 的姓名解析)
        "ResolveNames",
        "FindPeople",
        "GetPersona",
        "ExpandDL",
        # 文件夹与物品读取
        "FindFolder",
        "GetFolder",
        "FindItem",
        "GetItem",
        "GetAttachment",
        # 同步(增量读取)
        "SyncFolderItems",
        "SyncFolderHierarchy",
        # 日历
        "GetUserAvailability",
        "GetUserOofSettings",
        # 订阅读取(只拉取事件,不创建/删除订阅)
        "GetStreamingEvents",
        "GetEvents",
        # 属性/元数据(只读的内省)
        "GetUserConfiguration",
        "GetInboxRules",
        "GetDelegate",
        "GetMailTips",
        "GetRoomLists",
        "GetRooms",
        "GetSearchableMailboxes",
        "GetSharingMetadata",
    }
)

#: 明确点名的危险操作 —— 命中时报错信息更直白,便于定位误用
KNOWN_WRITE_OPERATIONS = frozenset(
    {
        "CreateItem", "UpdateItem", "DeleteItem", "MoveItem", "CopyItem",
        "SendItem", "ArchiveItem", "MarkAsJunk",
        "CreateFolder", "UpdateFolder", "DeleteFolder", "MoveFolder", "CopyFolder",
        "EmptyFolder",
        "CreateAttachment", "DeleteAttachment",
        "Subscribe", "Unsubscribe", "CreateSubscription", "DeleteSubscription",
        "SetUserOofSettings", "SetUserConfiguration",
        "AddDelegate", "UpdateDelegate", "RemoveDelegate",
        "CreateUserConfiguration", "DeleteUserConfiguration",
        "ApplyConversationAction",
        "CreateBooking", "UpdateBooking", "CancelBooking",
        "PerformReminderAction",
    }
)


class ReadOnlyViolation(RuntimeError):
    """尝试执行写操作时抛出。"""


class _NoDTD(ET.TreeBuilder):
    def doctype(self, name: str, pubid: str | None, system: str | None) -> None:
        raise ValueError("EWS 请求不应包含 DTD")


def _extract_operation(body: bytes | str | None) -> str | None:
    """只接受单一 SOAP 操作或独立的 Autodiscover POX 请求。"""
    from exchangelib.util import ANS, AUTODISCOVER_REQUEST_NS, MNS, SOAPNS

    if not isinstance(body, (bytes, str)) or not body:
        return None
    try:
        root = ET.fromstring(body, parser=ET.XMLParser(target=_NoDTD()))
    except (ET.ParseError, ValueError, LookupError):
        return None
    if root.tag == f"{{{AUTODISCOVER_REQUEST_NS}}}Autodiscover":
        return "Autodiscover"
    if root.tag != f"{{{SOAPNS}}}Envelope":
        return None
    bodies = root.findall(f"{{{SOAPNS}}}Body")
    if len(bodies) != 1 or len(bodies[0]) != 1:
        return None
    ns, _, name = bodies[0][0].tag.removeprefix("{").partition("}")
    if ns == MNS:
        return name
    if ns == ANS and name.endswith("RequestMessage"):
        return name.removesuffix("RequestMessage")
    return None


def classify(method: str, url: str, body: bytes | str | None) -> str | None:
    """判定一次请求是否允许。允许返回 None,否则返回拒绝原因。"""
    m = (method or "").upper()

    if m in FORBIDDEN_METHODS:
        return f"HTTP {m} 已被只读闸门拒绝"

    if m not in ("GET", "HEAD", "OPTIONS", "POST"):
        return "未登记的 HTTP 动词，已被只读闸门拒绝"

    if m == "POST":
        op = _extract_operation(body)
        if op is None:
            # 不是可识别的 EWS SOAP 信封。保守拒绝 —— 宁可少做也不误写。
            return (
                "POST 请求未能识别为已知的 EWS 读取操作,已被只读闸门拒绝"
                "(白名单制,未知操作一律不放行)"
            )
        if op in ALLOWED_EWS_OPERATIONS:
            return None
        if op in KNOWN_WRITE_OPERATIONS:
            return f"EWS 写操作 {op} 已被只读闸门拒绝"
        return "未登记的 EWS 操作，已被只读闸门拒绝"

    return None


# ------------------------------------------------------------------ 包装


def _check(method: str, url: str, body: bytes | str | None) -> None:
    reason = classify(method, url, body)
    if reason:
        from .paths import audit

        # 绝不记录 URL、请求正文和未知操作名。
        audit("readonly_blocked")
        raise ReadOnlyViolation(reason)


class ReadOnlyAuth:
    """在认证处理前校验请求。"""

    def __init__(self, inner: Any) -> None:
        self._inner = inner

    def __call__(self, r: Any) -> Any:
        _check(r.method, r.url, getattr(r, "body", None))
        return self._inner(r)

    def __repr__(self) -> str:  # pragma: no cover - 调试用
        return f"<ReadOnlyAuth wrapping {type(self._inner).__name__}>"


class ReadOnlySession:
    """在实例级保护 send，覆盖底层 Session.post 等便利方法。"""

    def __init__(self, inner: Any) -> None:
        object.__setattr__(self, "_inner", inner)
        object.__setattr__(self, "_send", inner.send)
        inner.send = self.send

    def __enter__(self) -> ReadOnlySession:
        return self

    def __exit__(self, *args: Any) -> None:
        self._inner.close()

    # -- 属性透传,但 auth 要做包装 --

    def __getattr__(self, name: str) -> Any:
        inner = object.__getattribute__(self, "_inner")
        val = getattr(inner, name)
        if name == "auth" and val is not None and not isinstance(val, ReadOnlyAuth):
            wrapped = ReadOnlyAuth(val)
            inner.auth = wrapped
            return wrapped
        return val

    def __setattr__(self, name: str, value: Any) -> None:
        inner = object.__getattribute__(self, "_inner")
        if name == "auth" and value is not None and not isinstance(value, ReadOnlyAuth):
            value = ReadOnlyAuth(value)
        setattr(inner, name, value)

    def request(self, method: str, url: str, *a: Any, **kw: Any) -> Any:
        _check(method, url, kw.get("data"))
        return self._inner.request(method, url, *a, **kw)

    def send(self, request: Any, **kw: Any) -> Any:
        """requests 的最终出口 —— 最后一处兜底。"""
        _check(
            getattr(request, "method", ""),
            getattr(request, "url", ""),
            getattr(request, "body", None),
        )
        return self._send(request, **kw)


# ------------------------------------------------------------------ 安装


_INSTALLED = False


def install() -> None:
    """包装 EWS 和 Autodiscover 共用的 raw_session，包含认证方式探测。"""
    global _INSTALLED
    if _INSTALLED:
        return

    from exchangelib.protocol import BaseProtocol

    # exchangelib 在部分异常路径以 ERROR 级别记录完整请求头和 XML。
    logging.getLogger("exchangelib").setLevel(logging.CRITICAL + 1)
    original = BaseProtocol.raw_session.__func__

    def guarded_raw_session(cls: Any, *args: Any, **kwargs: Any) -> ReadOnlySession:
        return ReadOnlySession(original(cls, *args, **kwargs))

    BaseProtocol.raw_session = classmethod(guarded_raw_session)
    _INSTALLED = True


def is_installed() -> bool:
    return _INSTALLED
