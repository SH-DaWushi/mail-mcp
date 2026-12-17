# -*- coding: utf-8 -*-
# Modified for mail-mcp: multi-protocol read routing, local setup and safe errors.
"""Read-only mail MCP. SMTP authenticates only; it cannot read or send mail."""
from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
import threading
from typing import Any

from exmcp.paths import audit, prepare_frozen_environment

prepare_frozen_environment()

from fastmcp import FastMCP

from exmcp import (
    __version__, client, credential_ui, credentials, deployment, dpapi, mail_queries,
    queries, readonly, redact, transport,
)
from exmcp.client import (
    ConfigMissing,
    ConnectionFailed,
    CredentialExpired,
    CredentialMissing,
    ExchangeError,
    ReadOnlyGuardTripped,
)

mcp = FastMCP("mail-mcp", version=__version__, mask_error_details=True)

#: 只读闸门在进程启动时就装好,任何连接都逃不掉
readonly.install()


# ---------------------------------------------------------------- 错误处理


def _need_credential(reason: str, hint: str = "") -> dict[str, Any]:
    """统一的「请去录入密码」回应。"""
    return redact.scrub({
        "ok": False,
        "need_credential": True,
        "status": "credential_required",
        "reason": reason,
        "next_action": "请在本机运行 mail-mcp --setup 或调用 setup_credential。不要在对话中输入凭据。",
        "hint": hint,
    })


def _fail(message: str, **extra: Any) -> dict[str, Any]:
    """Only static messages: even a scrubbed server exception can echo a secret."""
    return {"ok": False, "status": "error", "message": message, **extra}


def _guarded(fn: Any, *a: Any, **kw: Any) -> dict[str, Any]:
    """查询层按主题屏蔽密件，这里统一清洗查询结果并将异常翻译成静态错误。"""
    try:
        result = fn(*a, **kw)
        payload = {"ok": True, **result} if isinstance(result, dict) \
            else {"ok": True, "result": result}
        return redact.scrub(payload)
    except ConfigMissing:
        return {**_need_credential("请在本机完成邮箱设置。"), "status": "config_required"}
    except credentials.ProfileChanged:
        return {**_need_credential(credentials.RELOGIN), "likely_invalid": True}
    except deployment.DeploymentError:
        return _fail("请联系管理员检查部署配置，然后重新登录。", kind="deployment")
    except CredentialMissing:
        return _need_credential("没有可用的本地凭据。")
    except CredentialExpired:
        return _need_credential("服务器拒绝了已保存的凭据。", "请检查登录方式、账号状态或密码。")
    except ReadOnlyGuardTripped:
        return _fail("只读策略阻止了连接请求。", kind="readonly_guard_tripped")
    except readonly.ReadOnlyViolation:
        return _fail("只读策略阻止了该操作。", kind="readonly_blocked")
    except ConnectionFailed:
        return _fail("邮件服务连接失败，请检查网络、服务器地址、端口和 TLS 设置。", kind="connection")
    except redact.PrivateSubjectConfigError:
        return _fail("请检查 MAIL_MCP_PRIVATE_SUBJECTS 的格式。", kind="configuration")
    except client.FormError:
        return _fail("邮箱设置无效，请检查本机配置。", kind="configuration")
    except ExchangeError:
        return _fail("邮箱查询失败，请检查查询条件和邮箱访问权限。", kind="exchange")
    except Exception:
        return _fail("操作未完成，请检查本机环境和邮件服务状态。", kind="unexpected")


# ---------------------------------------------------------------- 配置与凭据


def _public_config(cfg: client.Config) -> dict[str, Any]:
    # Email, server paths, local file paths and free text can all contain a login.
    return {
        "protocol": cfg.protocol if cfg.protocol in _POLICIES else "unknown",
        "smtp_enabled": cfg.smtp_enabled is True,
        "email": "***" if cfg.email else "",
        "domain": "***" if cfg.domain else "",
        "service_endpoint": "***" if cfg.service_endpoint else "",
        "max_items": cfg.max_items if type(cfg.max_items) is int else None,
    }


def _status() -> dict[str, Any]:
    cred = credentials.load_credential()
    cfg = credentials.checked_config(cred)
    stale = bool(cred and (cred.fail_count or not cred.password))
    return {
        "configured": bool(cfg.email),
        "credential_saved": cred is not None,
        "credential": cred.to_public_dict() if cred else None,
        "likely_invalid": stale,
        "message": ("尚未保存凭据。请调用 setup_credential。" if not cred else
                    "已保存的凭据不可用，请重新录入。" if stale else "凭据已保存。"),
        "config": _public_config(cfg),
    }


@mcp.tool()
def configure(
    email: str = "",
    domain: str = "",
    service_endpoint: str = "",
    version: str = "",
    auth_type: str = "",
    max_items: int = 0,
) -> dict[str, Any]:
    """无参数查看脱敏配置。编译版和受管模式均不允许写入；源码交互版首次设置前可预填 EWS 参数。

    建议直接使用 setup_credential 选择协议并在本机核对服务器，切换账号或端点也必须使用该表单。
    不要传入登录名或密码。
    """
    def save() -> dict[str, Any]:
        if not any((email, domain, service_endpoint, version, auth_type, max_items)):
            return {**_status(), "config_file": client.CONFIG_FILE}
        if getattr(sys, "frozen", False) or deployment.load().managed:
            return _fail("不允许通过 MCP 写入配置，请使用本机认证页。", kind="configuration_locked")
        # Fail closed even if an existing credential cannot be decrypted right now.
        if credentials.load_credential() is not None or os.path.lexists(credentials.cred_path()):
            return _fail("已有凭据，请用 setup_credential 在本机重新验证并更改配置。",
                         kind="configuration_locked")
        cfg = client.load_config(None)
        if not 0 <= max_items <= 100_000 or cfg.protocol != "ews":
            return _fail("请检查 EWS 预填参数。", kind="configuration")
        cfg.email = email.strip() or cfg.email
        cfg.domain = domain.strip() or cfg.domain
        cfg.service_endpoint = service_endpoint.strip() or cfg.service_endpoint
        cfg.version = version.strip() or cfg.version
        cfg.auth_type = auth_type.strip() or cfg.auth_type
        cfg.max_items = max_items or cfg.max_items
        # Validate partial prefill just like the form; never persist the placeholder.
        client.config_from_form({**cfg.to_dict(), "email": cfg.email or "user@example.com"})
        client.save_config(cfg)
        client.clear_cache()
        return {"message": "EWS 预填配置已保存，请在本机核对服务器。",
                "config": _public_config(cfg), "config_file": client.CONFIG_FILE}

    return _guarded(save)


_prompt_lock = threading.Lock()
_auto_prompted = False


def _prompt(*, automatic: bool, expired: bool = False) -> credentials.Credential | None:
    """Never queue browser popups or auto-reopen a dismissed page on every probe."""
    global _auto_prompted
    if os.getenv("MAIL_MCP_NO_BROWSER") == "1" or not _prompt_lock.acquire(blocking=False):
        return None
    try:
        if automatic and (_auto_prompted or os.getenv("MAIL_MCP_AUTO_SETUP", "1") != "1"):
            return None
        _auto_prompted = True
        reason = "邮箱登录已失效，请重新验证。" if expired else "请核对服务器地址和登录方式。"
        cred = credentials.prompt_in_browser(reason=reason)
        if not automatic and cred is not None:
            _auto_prompted = False
        return cred
    finally:
        _prompt_lock.release()


def _setup() -> dict[str, Any]:
    cred = _prompt(automatic=False)
    if cred is None:
        return {"ok": False, "status": "cancelled", "credential_saved": False,
                "message": "未完成设置。请检查浏览器是否可用、已禁用或已有认证页面。"}
    # The form verifies and commits one encrypted credential/profile before returning.
    return {"status": "saved", "credential_saved": True,
            "message": "已验证并在本机加密保存邮箱设置。", "credential": cred.to_public_dict()}


@mcp.tool()
def setup_credential(reason: str = "") -> dict[str, Any]:
    """在本机浏览器中选择邮件协议并验证、保存凭据。请勿在对话中输入凭据。

    仅在用户可交互时调用。reason 保留兼容，不会显示调用方提供的自由文本。
    """
    return _guarded(_setup)


@mcp.tool()
def credential_status() -> dict[str, Any]:
    """查看凭据是否已保存、上次成功/失败时间。不联网、不弹窗。"""
    return _guarded(_status)


@mcp.tool()
def clear_credential() -> dict[str, Any]:
    """删除本机已保存的凭据和绑定配置，不修改服务器上的邮箱。"""
    def clear() -> dict[str, Any]:
        removed = credentials.clear_credential()
        return {"removed": removed, "message": "凭据已删除" if removed else "没有已保存的凭据"}

    return _guarded(clear)


def _verify(cfg: client.Config, cred: credentials.Credential) -> dict[str, Any]:
    inbox = calendar = None
    if cfg.protocol == "ews":
        account = transport.verify_ews(cfg, cred)
        inbox = client.folder_label(account.inbox)
        try:
            calendar = client.folder_label(account.calendar)
        except Exception as exc:
            # Some mailboxes have no calendar access. Never suppress an auth rejection.
            error = exc if isinstance(exc, ExchangeError) else client.classify_connect_error(exc)
            if isinstance(error, (CredentialExpired, ReadOnlyGuardTripped)):
                raise
    else:
        transport.verify(cfg, cred)
        if cfg.protocol in ("imap", "pop3"):
            inbox = "INBOX"
    return {
        "connected": True,
        "protocol": cfg.protocol,
        "smtp_verified": bool(cfg.smtp_enabled or cfg.protocol == "smtp"),
        "email": "***" if cfg.email else "",
        "readonly_guard": {
            "active": readonly.is_installed(),
            "allowed_operations": len(readonly.ALLOWED_EWS_OPERATIONS) if cfg.protocol == "ews" else None,
            "policy": _POLICIES[cfg.protocol],
        },
        "inbox": inbox,
        "calendar": calendar,
    }


def _execute(name: str, cred: credentials.Credential | None, *args: Any) -> dict[str, Any]:
    if not cred or not cred.username or not cred.password:
        raise CredentialMissing()
    if cred.fail_count:
        raise CredentialExpired()  # Do not retry a rejected password even for verify_connection.
    cfg = credentials.checked_config(cred)
    # Legacy credentials have no embedded profile. If clear + configure ran between
    # the two file reads, never combine the old login with a newly written endpoint.
    if not cred.profile:
        if cfg.protocol != "ews" or cfg.smtp_enabled:
            raise ConfigMissing()
        if credentials.load_credential() != cred:
            raise CredentialMissing()
    try:
        if name == "verify_connection":
            result = _verify(cfg, cred)
        elif cfg.protocol == "ews":
            account = client.connect(cfg, cred)
            result = getattr(queries, name)(account, *args)
        else:
            result = mail_queries.dispatch(name, cfg, cred, *args)
    except Exception as exc:
        # EWS makes requests lazily, including during iteration after connect().
        error = exc
        if cfg.protocol == "ews" and not isinstance(exc, (
            ExchangeError, readonly.ReadOnlyViolation, client.FormError, redact.PrivateSubjectConfigError,
            deployment.DeploymentError,
        )):
            error = client.classify_connect_error(exc)
        if isinstance(error, CredentialExpired):
            credentials.mark_failure(cred)
        if error is exc:
            raise
        raise error from exc
    if result.get("ok", True):
        credentials.mark_success(cred)
    return result


def _request(name: str, *args: Any) -> dict[str, Any]:
    global _auto_prompted
    # Allow the 100,000-item sentinel used by existing daily digest clients.
    if any(type(value) is int and not 0 <= value <= 100_000 for value in args):
        return _fail("请使用 0 到 100000 之间的分页、天数或长度参数。", kind="argument")
    try:
        return _execute(name, credentials.load_credential(), *args)
    except (CredentialMissing, CredentialExpired, ConfigMissing, credentials.ProfileChanged) as exc:
        if name == "verify_connection":
            raise
        replacement = _prompt(automatic=True, expired=isinstance(exc, CredentialExpired))
        if replacement is None:
            raise
        # Retry the original read once, using only the freshly verified snapshot.
        result = _execute(name, replacement, *args)
        _auto_prompted = False
        return result


@mcp.tool()
def verify_connection() -> dict[str, Any]:
    """验证已保存的邮箱连接。不弹窗、不重试失效凭据。SMTP 只验证登录，不发信。"""
    return _guarded(_request, "verify_connection")


# ---------------------------------------------------------------- 邮件


@mcp.tool()
def list_inbox(limit: int = 50, offset: int = 0, unread_only: bool = False) -> dict[str, Any]:
    """读取收件箱,按接收时间倒序。

    Args:
        limit: 返回条数,默认 50。
        offset: 跳过前 N 条,用于翻页。
        unread_only: 只看未读。
    """
    return _guarded(_request, "list_inbox", limit, offset, unread_only)


@mcp.tool()
def list_sent(limit: int = 50, offset: int = 0) -> dict[str, Any]:
    """读取发件箱(已发送邮件),按发送时间倒序。"""
    return _guarded(_request, "list_sent", limit, offset)


@mcp.tool()
def list_folders() -> dict[str, Any]:
    """列出邮箱里的邮件文件夹(名称、总数、未读数)。"""
    return _guarded(_request, "list_folders")


@mcp.tool()
def list_folder(folder_name: str, limit: int = 50, offset: int = 0) -> dict[str, Any]:
    """读取指定名称的邮件文件夹。

    Args:
        folder_name: 文件夹名,如「收件箱」「已删除邮件」「项目A」。
    """
    return _guarded(_request, "list_folder", folder_name, limit, offset)


@mcp.tool()
def search_mail(
    keyword: str = "",
    sender: str = "",
    recipient: str = "",
    since: str = "",
    until: str = "",
    folder_name: str = "",
    limit: int = 50,
    offset: int = 0,
    unread_only: bool = False,
) -> dict[str, Any]:
    """搜索邮件。默认在收件箱+发件箱里搜,跨文件夹结果按时间合并排序。

    Args:
        keyword: 主题或正文包含的关键词。
        sender: 发件人邮箱片段,如 @example.com。
        recipient: 收件人/抄送邮箱片段。
        since: 起始日期 YYYY-MM-DD(含当天)。
        until: 结束日期 YYYY-MM-DD(含当天)。
        folder_name: 限定到某个文件夹;留空则搜收件箱+发件箱。
        limit: 返回条数上限,默认 50。
        offset: 跳过前 N 条。
        unread_only: 只看未读。

    什么都不给时会默认查最近 30 天,避免全量拉取。
    """
    return _guarded(
        _request, "search_mail", keyword or None, sender or None, recipient or None,
        since or None, until or None, folder_name or None, limit, offset,
        unread_only,
    )


@mcp.tool()
def get_message(message_id: str, body_len: int = 4000) -> dict[str, Any]:
    """按 ID 取单封邮件的完整内容与附件清单。**不会**标记为已读。

    Args:
        message_id: 从 list_inbox / search_mail 结果里拿到的 id。
        body_len: 正文截断长度,默认 4000 字符。
    """
    return _guarded(_request, "get_message", message_id, body_len)


# ---------------------------------------------------------------- 日历


@mcp.tool()
def list_calendar(
    since: str = "",
    until: str = "",
    days: int = 7,
    limit: int = 50,
    offset: int = 0,
) -> dict[str, Any]:
    """按区间相交读取 EWS 日历，最多扫描 500 项。truncated 为真时请缩小时间窗。

    Args:
        since: 起始日期 YYYY-MM-DD。
        until: 结束日期 YYYY-MM-DD。
        days: since/until 都给时忽略;否则取最近 N 天,默认 7。
        limit: 返回条数上限。
        offset: 跳过前 N 条。
    """
    return _guarded(_request, "list_calendar", since or None, until or None, days, limit, offset)


# ---------------------------------------------------------------- 聚合视图


@mcp.tool()
def person_timeline(
    person: str,
    since: str = "",
    until: str = "",
    days: int = 30,
    mail_limit: int = 30,
    event_limit: int = 30,
) -> dict[str, Any]:
    """按人聚合邮件及日程。只有 EWS 支持日程，最多扫描 500 项。

    truncated 为真表示覆盖不完整，请缩小时间窗，检查 calendar_truncated 和 mail_truncated。

    EWS 会先用通讯录解析这个人(姓名→邮箱地址),再据此匹配:
      * 邮件:其出现在发件人 / 收件人 / 抄送
      * 日程:其为主持人或参与者
    解析不到就用原始串做模糊匹配。

    Args:
        person: 姓名或邮箱,如「张三」或 user@example.com。
        since/until: 时间窗 YYYY-MM-DD。
        days: 未给时间窗时取最近 N 天,默认 30。
        mail_limit / event_limit: 邮件与日程各自的返回上限。
    """
    return _guarded(_request, "person_timeline", person, since or None, until or None,
                    days, mail_limit, event_limit)


@mcp.tool()
def timespan_digest(
    since: str = "",
    until: str = "",
    days: int = 7,
    mail_limit: int = 50,
    event_limit: int = 50,
) -> dict[str, Any]:
    """按时间段聚合邮件并附按天分布。仅 EWS 包含日程，POP3 只覆盖收件箱。

    EWS 日历最多扫描 500 项；truncated 为真表示覆盖不完整，请缩小时间窗。

    Args:
        since/until: 时间窗 YYYY-MM-DD,如 2026-10-01 / 2026-10-31。
        days: 未给时间窗时取最近 N 天,默认 7。
        mail_limit / event_limit: 邮件与日程各自的返回上限。
    """
    return _guarded(_request, "timespan_digest", since or None, until or None,
                    days, mail_limit, event_limit)


# ---------------------------------------------------------------- 只读自检


@mcp.tool()
def security_policy() -> dict[str, Any]:
    """查看入模前脱敏策略:密件屏蔽、敏感遮盖、附件限制。

    ★ 定位:这是**数据进入模型前的脱敏**,不是安全边界 ——
      目的是减少信息流入模型的机会,不阻止本机读取,遮盖也可逆。

    三条规则都由工具层强制,不依赖调用方自觉:

    1. 密件只读标题 —— 主题含 `[密]` / `【密】` 的邮件不返回正文
       (`preview` 与 `body` 均为空,带 `is_confidential: true`)。
       收件箱、发件箱、搜索、聚合视图一律生效。
    2. 敏感信息遮盖 —— 手机号保留前 3 后 4(中间四位 `x`);
       身份证只保留前 4 位(其余 `x`)。
    3. 附件只读名称 —— 只返回 name/size/类型,不返回附件内容。
    """
    return {
        "ok": True,
        "positioning": (
            "入模前脱敏(非安全边界):在内容进入模型上下文前拿掉/遮住"
            "不该进模型的字段,降低信息经模型流转的泄露面。"
            "它不改变本机可读性与遮盖可逆性。"
        ),
        "confidential_rule": {
            "markers": ["[密]", "【密】"],
            "scope": "主题匹配;收件箱/发件箱/搜索/聚合视图",
            "effect": "preview 与 body 置空(is_confidential=true),仅保留标题与元数据",
            "note": "默认不匹配 [密集]/【密码】/[机密]。可用 MAIL_MCP_PRIVATE_SUBJECTS 追加主题规则。",
        },
        "redaction_rule": {
            "mobile": "保留前 3 位与后 4 位,中间四位替换为 x(例 138xxxx5678)",
            "id_card_18": "只保留前 4 位,其余 14 位为 x",
            "id_card_15": "只保留前 4 位,其余 11 位为 x",
            "scope": "所有返回给模型的文本字段(统一出口清洗)",
        },
        "attachment_rule": {
            "returned_fields": list(redact.ATTACHMENT_FIELDS),
            "effect": "只返回元数据,不返回附件内容;带 content_withheld 标记",
        },
        "url_token_rule": {
            "effect": "遮盖 URL 查询串里的认证令牌取值(auth=***…),"
                      "保留域名、路径与其它参数",
        },
        "applied_at": "邮件查询结果在 _guarded 中经过 redact.scrub()。这是输出处理，并非访问控制。",
        "limits": [
            "邮件正文或附件可能被读取到本机进程内存。",
            "遮盖可逆:手机号遮 4 位、身份证保留前 4 位,是降低可读性,不是加密。",
            "不阻止本机有权者直接读取数据文件 —— 本层不经过那条路径。",
        ],
    }


_POLICIES = {
    "ews": "仅允许白名单中的 EWS 读取操作。",
    "imap": "只读打开文件夹，读取邮件不标记已读。",
    "pop3": "只读收件箱，不删除邮件。",
    "smtp": "仅验证登录，不能读信或发信。",
}


@mcp.tool()
def readonly_policy() -> dict[str, Any]:
    """查看各协议只读范围及 EWS 操作白名单。"""
    return {
        "ok": True,
        "protocols": _POLICIES.copy(),
        "guard_active": readonly.is_installed(),
        "enforcement": "传输层 —— 解析 EWS SOAP 操作名,非白名单操作在发出前抛异常",
        "allowed_methods": ["GET", "HEAD", "OPTIONS"],
        "forbidden_methods": sorted(readonly.FORBIDDEN_METHODS),
        "allowed_ews_operations": sorted(readonly.ALLOWED_EWS_OPERATIONS),
        "blocked_ews_operations": sorted(readonly.KNOWN_WRITE_OPERATIONS),
        "policy": "白名单制:未登记的操作一律拒绝(包括未来新增的写操作)",
    }


def _selftest() -> dict[str, Any]:
    def envelope(operation: str) -> bytes:
        return (
            "<s:Envelope xmlns:s='http://schemas.xmlsoap.org/soap/envelope/' "
            "xmlns:m='http://schemas.microsoft.com/exchange/services/2006/messages'>"
            f"<s:Body><m:{operation}/></s:Body></s:Envelope>"
        ).encode("ascii")

    cases = [
        ("GET", None, True, "普通 GET"),
        ("POST", envelope("FindItem"), True, "FindItem 读"),
        ("POST", envelope("CreateItem"), False, "CreateItem 写"),
        ("POST", envelope("SendItem"), False, "SendItem 发信"),
        ("POST", envelope("DeleteItem"), False, "DeleteItem 删信"),
        ("DELETE", None, False, "HTTP DELETE"),
        ("POST", b"<x>garbage</x>", False, "非 SOAP POST"),
    ]
    results = []
    all_ok = True
    for method, body, expect_pass, desc in cases:
        reason = readonly.classify(method, "https://m/EWS/Exchange.asmx", body)
        passed = reason is None
        if passed != expect_pass:
            all_ok = False
        results.append({
            "case": desc, "method": method, "expected": "allow" if expect_pass else "block",
            "actual": "allow" if passed else "block", "pass": passed == expect_pass,
            "reason": reason,
        })
    return {"ok": True, "all_passed": all_ok, "guard_active": readonly.is_installed(),
            "results": results}


@mcp.tool()
def selftest_readonly() -> dict[str, Any]:
    """离线自检 EWS 只读策略：用构造的 SOAP 请求检查允许与拒绝的操作。"""
    return _guarded(_selftest)


def _cli_selftest() -> dict[str, Any]:
    """Exercise bundled assets and Windows encryption without opening the user store."""
    result = _selftest()
    try:
        page = credential_ui.form_html(token="offline-check", config=deployment.form_config({}))
        ui_ready = all(part in page for part in ("offline-check", "<style>", "<script>", "/submit", "data:image/"))
    except Exception:
        ui_ready = False
    try:
        data, entropy = secrets.token_bytes(32), secrets.token_bytes(16)
        dpapi_ready = dpapi.decrypt(dpapi.encrypt(data, entropy), entropy) == data
    except Exception:
        dpapi_ready = False
    passed = result["all_passed"] and result["guard_active"] and ui_ready and dpapi_ready
    return {**result, "ok": passed, "all_passed": passed, "ui_ready": ui_ready, "dpapi_ready": dpapi_ready}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mail-mcp", description="Read-only mail MCP server (stdio)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--setup", action="store_true", help="Open the local mailbox setup page")
    mode.add_argument("--selftest", action="store_true", help="Check EWS policy, local UI and DPAPI offline")
    mode.add_argument("--check-config", action="store_true", help="Validate deployment settings without opening a mailbox")
    args = parser.parse_args(argv)
    try:
        deployment.load()
        redact._private_subjects()  # Also validate additional environment rules.
        if args.check_config:
            print(json.dumps({"ok": True, **deployment.summary()}, ensure_ascii=True))
            return 0
    except (deployment.DeploymentError, redact.PrivateSubjectConfigError) as exc:
        print(json.dumps(_fail(str(exc), kind="deployment"), ensure_ascii=True), file=sys.stderr)
        return 2
    if args.selftest or args.setup:
        result = _guarded(_cli_selftest if args.selftest else _setup)
        # Redirected Windows stdout may use the local ANSI code page rather than UTF-8.
        print(json.dumps(result, ensure_ascii=True))
        return 0 if result["ok"] and result.get("all_passed", True) else 1
    audit("server_start")
    mcp.run(transport="stdio", show_banner=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
