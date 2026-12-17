"""只读邮箱会话和候选配置验证。验证不加载或保存任何账户数据。"""

from __future__ import annotations

import imaplib
import poplib
import smtplib
import ssl
from contextlib import contextmanager, suppress
from typing import Any, Iterator

from . import client, redact
from .credentials import Credential

TIMEOUT = 15
_IMAP_ERROR = imaplib.IMAP4.error
_IMAP_ABORT = imaplib.IMAP4.abort


class SMTPRejected(client.CredentialExpired):
    """SMTP 凭据被拒；不代表收件服务也失败。"""


class SMTPFailed(client.ConnectionFailed):
    """SMTP 连接、协议或加密失败。"""


def _classify(exc: Exception, login: bool) -> client.ExchangeError:
    """不要转述服务端返回的原文，部分服务会回显完整命令。"""
    if isinstance(exc, smtplib.SMTPAuthenticationError):
        rejected = exc.smtp_code in (534, 535)
    elif isinstance(exc, _IMAP_ERROR) and not isinstance(exc, _IMAP_ABORT):
        reason = str(exc).upper()
        rejected = (login or "AUTHENTICATIONFAILED" in reason) and not any(
            s in reason for s in ("UNAVAILABLE", "SERVERBUG", "PRIVACYREQUIRED", "COMMAND ERROR")
        )
    elif isinstance(exc, poplib.error_proto):
        reason = str(exc).upper()
        rejected = (login or "[AUTH]" in reason) and not any(
            s in reason for s in ("[SYS", "[IN-USE]", "EOF", "TIMEOUT", "LOCKED")
        )
    else:
        rejected = False
    if rejected:
        return client.CredentialExpired("服务器拒绝了登录，请检查账号、密码或应用专用密码。")
    if isinstance(exc, ssl.SSLError):
        return client.ConnectionFailed("TLS 握手或证书验证失败，请检查主机名、证书和加密方式。")
    if isinstance(exc, TimeoutError):
        return client.ConnectionFailed("邮件服务器连接或响应超时。")
    return client.ConnectionFailed("邮件服务连接或读取失败，请检查地址、端口、加密方式和权限。")


def _tls(host: str, port: int, security: str) -> ssl.SSLContext:
    if (not client._valid_host(host) or type(port) is not int or not 1 <= port <= 65535
            or security not in ("ssl", "starttls")):
        raise client.ConnectionFailed("邮件服务器或加密方式配置无效。")
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


@contextmanager
def session(cfg: client.Config, cred: Credential) -> Iterator[imaplib.IMAP4 | poplib.POP3]:
    """先完成 TLS 再认证。IMAP 不 CLOSE，POP3 不 QUIT，避免触发删除提交。"""
    client.check_binding(cfg, cred)
    if cfg.protocol not in ("imap", "pop3"):
        raise client.ConnectionFailed("只有 IMAP 和 POP3 支持此只读会话。")
    conn = None
    login = False
    ready = False
    try:
        ctx = _tls(cfg.host, cfg.port, cfg.security)
        if cfg.protocol == "imap":
            if cfg.security == "ssl":
                conn = imaplib.IMAP4_SSL(cfg.host, cfg.port, ssl_context=ctx, timeout=TIMEOUT)
            else:
                conn = imaplib.IMAP4(cfg.host, cfg.port, timeout=TIMEOUT)
                if conn.starttls(ssl_context=ctx)[0] != "OK":
                    raise client.ConnectionFailed("IMAP 服务器不支持安全升级。")
            login = True
            if conn.login(cred.username, cred.password)[0] != "OK":
                raise client.CredentialExpired("IMAP 服务器拒绝了登录。")
        else:
            if cfg.security == "ssl":
                conn = poplib.POP3_SSL(cfg.host, cfg.port, context=ctx, timeout=TIMEOUT)
            else:
                conn = poplib.POP3(cfg.host, cfg.port, timeout=TIMEOUT)
                if not conn.stls(context=ctx).startswith(b"+OK"):
                    raise client.ConnectionFailed("POP3 服务器不支持安全升级。")
            login = True
            conn.user(cred.username)
            conn.pass_(cred.password)
        login = False
        ready = True
        yield conn
    except (client.ExchangeError, redact.PrivateSubjectConfigError):
        raise
    except Exception as exc:
        raise _classify(exc, login) from None
    finally:
        if conn is not None:
            with suppress(Exception):
                if cfg.protocol == "imap":
                    if ready:
                        conn.logout()
                    else:
                        conn.shutdown()
                else:
                    conn.close()


def _authenticate_once(conn: smtplib.SMTP, cred: Credential) -> None:
    """SMTP.login 会在密码被拒后依次尝试多个机制；这里只选一次。"""
    conn.ehlo_or_helo_if_needed()
    offered = conn.esmtp_features.get("auth", "").upper().split()
    for mechanism, auth in (("PLAIN", conn.auth_plain), ("LOGIN", conn.auth_login),
                            ("CRAM-MD5", conn.auth_cram_md5)):
        if mechanism in offered:
            conn.user, conn.password = cred.username, cred.password
            try:
                if conn.auth(mechanism, auth)[0] != 235:
                    raise SMTPFailed("SMTP 服务器未确认本次登录。")
            finally:
                conn.user = conn.password = None
            return
    raise SMTPFailed("SMTP 服务器未提供支持的密码认证方式。")


def _smtp(cfg: client.Config, cred: Credential) -> None:
    """只做加密握手及 AUTH；此模块不提供发送接口。"""
    if cfg.protocol == "smtp":
        host, port, security = cfg.host, cfg.port, cfg.security
    elif cfg.smtp_enabled:
        host, port, security = cfg.smtp_host, cfg.smtp_port, cfg.smtp_security
    else:
        return
    conn = None
    ready = False
    try:
        ctx = _tls(host, port, security)
        if security == "ssl":
            conn = smtplib.SMTP_SSL(host, port, context=ctx, timeout=TIMEOUT)
        else:
            conn = smtplib.SMTP(host, port, timeout=TIMEOUT)
            if conn.starttls(context=ctx)[0] != 220:
                raise SMTPFailed("SMTP 服务器不支持安全升级。")
        _authenticate_once(conn, cred)
        ready = True
    except Exception as exc:
        if isinstance(_classify(exc, True), client.CredentialExpired):
            raise SMTPRejected("SMTP 服务器拒绝了登录，请检查账号和密码。") from None
        raise SMTPFailed("SMTP 连接失败，请检查服务器、证书、加密和认证方式。") from None
    finally:
        if conn is not None:
            if ready:
                with suppress(Exception):
                    conn.quit()
            with suppress(Exception):
                conn.close()


def verify_ews(cfg: client.Config, cred: Credential) -> Any:
    """返回已实际读取过收件箱的 Account，供兼容接口继续查询文件夹。"""
    account = client.connect_candidate(cfg, cred)
    _smtp(cfg, cred)
    return account


def verify(cfg: client.Config, cred: Credential) -> None:
    """逐项验证，只在所有已配置的服务均成功时返回。"""
    if cfg.protocol == "ews":
        verify_ews(cfg, cred)
        return
    client.check_binding(cfg, cred)
    if cfg.protocol != "smtp":
        with session(cfg, cred) as conn:
            if cfg.protocol == "imap":
                if conn.select("INBOX", readonly=True)[0] != "OK":
                    raise client.ConnectionFailed("无法只读访问 IMAP 收件箱。")
            else:
                conn.stat()
    _smtp(cfg, cred)
