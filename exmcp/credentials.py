# mail-mcp 独立项目修改（Apache-2.0）：同源验证会话、单次提交与配置/凭据联合加密保存。
"""凭据:DPAPI 加密存储 + 本机浏览器表单录入。

安全模型
--------
* 账号/密码**不经过 Agent 上下文**,也不进 MCP 的 tool 返回值。
* 录入走 127.0.0.1 上的短命 HTTP 服务:随机高位端口 + 一次性 token,
  仅验证成功才写入。服务在成功或超时后关停。
* 落盘为 DPAPI 密文(%APPDATA%\\mail-mcp\\credentials.dpapi),
  只有当前 Windows 用户能解开。
* 审计日志只记"发生了录入/清除",绝不记值。
"""

from __future__ import annotations

import json
import os
import secrets
import sys
import threading
import time
import webbrowser
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TYPE_CHECKING, Any

from . import credential_ui, dpapi
from .paths import atomic_write_bytes, audit, path_in_home

if TYPE_CHECKING:
    from . import client

CRED_FILE = "credentials.dpapi"
_ENTROPY = b"exchange-mcp.credentials.v1"  # 兼容显式指定目录中的旧记录

DEFAULT_TIMEOUT_S = 300

_store_lock = threading.RLock()
_prompt_lock = threading.Lock()


@dataclass
class Credential:
    username: str = field(repr=False)
    password: str = field(repr=False)
    domain: str = field(default="", repr=False)
    saved_at: float = 0.0
    last_ok_at: float | None = None
    last_fail_at: float | None = None
    fail_count: int = 0
    profile: dict = field(default_factory=dict, repr=False)

    def as_ntlm_username(self) -> str:
        """返回给 exchangelib 的用户名形式。

        NTLM 下 exchangelib 期望 DOMAIN\\user 或 user@domain。
        已带分隔符的原样返回,否则用 domain 前缀。
        """
        u = self.username
        if "\\" in u or "@" in u:
            return u
        if self.domain:
            return f"{self.domain}\\{u}"
        return u

    def to_public_dict(self) -> dict[str, Any]:
        """脱敏视图:可安全进 Agent 上下文。"""
        return {
            "password_set": bool(self.password),
            "saved_at": self.saved_at,
            "last_ok_at": self.last_ok_at,
            "last_fail_at": self.last_fail_at,
            "fail_count": self.fail_count,
        }


# ---------------------------------------------------------------- 存储


def cred_path() -> str:
    return path_in_home(CRED_FILE)


def _serialize(c: Credential) -> dict[str, Any]:
    return {
        "username": c.username,
        "password": c.password,
        "domain": c.domain,
        "saved_at": c.saved_at,
        "last_ok_at": c.last_ok_at,
        "last_fail_at": c.last_fail_at,
        "fail_count": c.fail_count,
        "profile": c.profile,
    }


def save_credential(c: Credential) -> str:
    """DPAPI 加密后原子落盘。返回路径。"""
    blob = dpapi.encrypt(
        json.dumps(_serialize(c), ensure_ascii=False).encode("utf-8"), _ENTROPY
    )
    p = cred_path()
    with _store_lock:
        atomic_write_bytes(p, blob, mode=0o600)
    audit("credential_saved")
    return p


def load_credential() -> Credential | None:
    """读取凭据。不存在/解密失败返回 None(不抛,以免噪声)。"""
    try:
        with _store_lock, open(cred_path(), "rb") as f:
            raw = f.read()
        obj = json.loads(dpapi.decrypt(raw, _ENTROPY).decode("utf-8"))
        if not isinstance(obj.get("profile", {}), dict):
            return None
        if not all(isinstance(obj.get(k, ""), str) for k in ("username", "password", "domain")):
            return None
        if any(type(obj.get(k)) not in (int, float, type(None))
               for k in ("saved_at", "last_ok_at", "last_fail_at")):
            return None
        if type(obj.get("fail_count", 0)) is not int:
            return None
        return Credential(
            username=obj["username"],
            password=obj["password"],
            domain=obj.get("domain", ""),
            saved_at=obj.get("saved_at", 0.0),
            last_ok_at=obj.get("last_ok_at"),
            last_fail_at=obj.get("last_fail_at"),
            fail_count=obj.get("fail_count", 0),
            profile=obj.get("profile", {}),
        )
    except FileNotFoundError:
        return None
    except Exception:
        audit("credential_load_failed")
        return None


def clear_credential() -> bool:
    with _store_lock:
        try:
            os.remove(cred_path())
        except FileNotFoundError:
            return False
        audit("credential_cleared")
        return True


class ProfileChanged(RuntimeError):
    """An old profile must not supply a password to a new deployment target."""


RELOGIN = "已保存的邮箱设置与当前策略不符，请核对服务器并重新登录。"


def checked_config(cred: Credential | None) -> client.Config:
    """Return the original validated snapshot; never rebind using deployment defaults."""
    from . import client, deployment

    if not cred or not cred.profile:
        if deployment.load().managed or getattr(sys, "frozen", False):
            if cred:
                raise ProfileChanged()
            return client.Config()  # Never prefill the EXE from a writable legacy config.
    cfg = client.load_config(cred)
    if cred:
        try:
            client.check_binding(cfg, cred)
        except (client.ExchangeError, deployment.DeploymentError):
            deployment.load()  # Invalid policy is an operator error, not a login failure.
            raise ProfileChanged() from None
    return cfg


def _mark(cred: Credential | None, success: bool) -> int:
    """仅更新仍对应本次连接的账号，不用旧快照覆盖新登录。"""
    with _store_lock:
        c = load_credential()
        if c is None or (cred is not None and (
            c.saved_at != cred.saved_at or c.username != cred.username or
            c.domain != cred.domain or c.password != cred.password or c.profile != cred.profile
        )):
            return 0
        if success:
            c.last_ok_at = time.time()
            c.fail_count = 0
        else:
            c.last_fail_at = time.time()
            c.fail_count += 1
        save_credential(c)
        return c.fail_count


def mark_success(cred: Credential | None = None) -> None:
    _mark(cred, True)


def mark_failure(cred: Credential | None = None) -> int:
    return _mark(cred, False)


# ---------------------------------------------------------------- 浏览器录入


_EXPIRED = "登录页面已过期或已提交，请重新发起设置。"


class _PromptServer(ThreadingHTTPServer):
    """每次设置一个短命服务。网络验证不能持有提交锁，否则无法及时超时。"""

    allow_reuse_address = False

    def __init__(self, timeout_s: int, **form_args: Any):
        self.token = secrets.token_urlsafe(32)
        self.form_args = form_args
        self.deadline = time.monotonic() + timeout_s
        self.result: Credential | None = None
        self.finished = threading.Event()
        self.commit_lock = threading.Lock()
        self.verifying = threading.Lock()
        self.slots = threading.BoundedSemaphore(12)
        super().__init__(("127.0.0.1", 0), _Handler)
        self.host = f"127.0.0.1:{self.server_port}"
        self.origin = "http://" + self.host

    def expired(self) -> bool:
        return self.finished.is_set() or time.monotonic() >= self.deadline

    def wait_for_submission(self) -> None:
        from anyio.from_thread import check_cancelled

        while (remaining := self.deadline - time.monotonic()) > 0:
            if self.finished.wait(min(0.25, remaining)):
                return
            try:
                check_cancelled()  # MCP cancellation/EOF must also close the listening socket.
            except RuntimeError:  # Plain --setup is not running in an AnyIO worker.
                self.finished.wait(max(0, self.deadline - time.monotonic()))
                return

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address):
        # 不向 MCP stderr 输出请求路径、表单或第三方异常。
        pass


class _Handler(BaseHTTPRequestHandler):
    server: _PromptServer
    server_version = "mail-mcp"
    timeout = 5

    # 静音默认 stderr 日志,避免噪声污染 MCP 的 stdio
    def log_message(self, *args: Any) -> None:  # noqa: D102
        pass

    def _send(self, code: int, body: str, ctype: str = "text/html; charset=utf-8") -> None:
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", (
            "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'; "
            "style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; connect-src 'self'"
        ))
        self.end_headers()
        self.wfile.write(data)

    def _reply(self, code: int, message: str = "") -> None:
        payload = {"ok": True} if code == 200 else {"ok": False, "message": message}
        self._send(code, json.dumps(payload, ensure_ascii=False), "application/json; charset=utf-8")

    def _same_origin(self) -> bool:
        if self.headers.get_all("Host") != [self.server.host]:
            return False
        origins = self.headers.get_all("Origin")
        return origins == [self.server.origin] or (self.command == "GET" and origins is None)

    def do_GET(self) -> None:  # noqa: N802
        st = self.server
        if not self._same_origin() or not self.path.isascii() or not secrets.compare_digest(
            self.path, "/?t=" + st.token
        ):
            self._send(403, "请从本机邮箱设置工具重新打开登录页面。")
            return
        if st.expired():
            self._send(410, _EXPIRED)
            return
        self._send(200, credential_ui.form_html(token=st.token, **st.form_args))

    def do_POST(self) -> None:  # noqa: N802
        st = self.server
        if self.path != "/submit":
            self._reply(404, "提交地址无效。")
            return
        if not self._same_origin():
            self._reply(403, "请求来源无效，请从本机登录页面重试。")
            return
        if (len(self.headers.get_all("Content-Type", [])) != 1 or
                self.headers.get_content_type() != "application/json"):
            self._reply(415, "请通过登录页面提交 JSON。")
            return
        lengths = self.headers.get_all("Content-Length", [])
        if ("Transfer-Encoding" in self.headers or len(lengths) != 1 or
                len(lengths[0]) > 5 or not lengths[0].isascii() or not lengths[0].isdigit()
                or not 0 < int(lengths[0]) <= 16384):
            self._reply(400, "提交内容为空或过长，请检查各字段。")
            return
        try:
            n = int(lengths[0])
            raw = self.rfile.read(n)
            data = json.loads(raw.decode("utf-8"))
            if len(raw) != n or not isinstance(data, dict):
                raise ValueError
        except (ValueError, RecursionError, OSError):
            self._reply(400, "无法读取提交内容，请重新提交。")
            return
        token = data.pop("token", None)
        if not isinstance(token, str) or not token.isascii() or not secrets.compare_digest(token, st.token):
            self._reply(403, _EXPIRED)
            return
        if not st.verifying.acquire(blocking=False):
            self._reply(409, "正在验证，请等待当前请求结束，不要重复提交。")
            return
        try:
            if st.expired():
                self._reply(410, _EXPIRED)
                return
            self._submit(data)
        finally:
            st.verifying.release()

    def _submit(self, data: dict) -> None:
        from . import client, deployment, transport

        st = self.server
        username = data.pop("username", None)
        password = data.pop("password", None)
        if not isinstance(username, str) or not username.strip() or not isinstance(password, str) or not password:
            self._reply(400, "账号和密码不能为空，请检查登录名和密码或授权码。")
            return
        if any(c in username or c in password for c in "\r\n\0"):
            self._reply(400, "账号或密码包含换行或空字符，请检查粘贴内容。")
            return
        try:
            cfg = client.config_from_form(data)
            deployment.check(cfg)
            cred = Credential(username.strip(), password, cfg.domain, profile=cfg.to_dict())
        except (client.FormError, deployment.DeploymentError) as exc:
            self._reply(400, str(exc))  # 两类错误均只包含可展示的静态文案。
            return
        except Exception:
            self._reply(400, "配置格式有误，请检查邮箱、协议、服务器、端口和加密方式。")
            return
        try:
            transport.verify(cfg, cred)
        except deployment.DeploymentError as exc:
            self._reply(400, str(exc))
            return
        except transport.SMTPRejected:
            self._reply(401, "SMTP 发件服务器拒绝了登录。请核对账号、密码或授权码，并确认已开启 SMTP 认证。")
            return
        except transport.SMTPFailed:
            self._reply(502, "无法连接 SMTP 发件服务器。请核对 SMTP 地址、端口和加密方式，并检查证书及网络。")
            return
        except client.CredentialExpired:
            self._reply(401, "认证未通过。请检查登录名、域、密码或授权码，以及邮箱是否启用了所选协议。")
            return
        except client.ConnectionFailed:
            self._reply(502, "无法连接邮箱服务。请核对服务器地址、端口、加密方式和证书，并确认网络或 VPN 可用。")
            return
        except client.ReadOnlyGuardTripped:
            self._reply(502, "只读保护阻止了 Exchange 验证。请联系维护者检查兼容性，无需反复输入密码。")
            return
        except Exception:
            self._reply(502, "邮箱验证未完成，请确认协议及服务是否可用，稍后重试。")
            return
        with st.commit_lock:
            if st.expired():
                self._reply(410, _EXPIRED)
                return
            try:
                deployment.check(cfg)  # The policy may have changed during verification.
                cred.saved_at = cred.last_ok_at = time.time()
                save_credential(cred)
            except deployment.DeploymentError as exc:
                self._reply(400, str(exc))
                return
            except Exception:
                self._reply(500, "验证通过但未能保存。请检查 Windows 用户加密服务、数据目录权限和剩余空间后重试。")
                return
            st.result = cred
            try:
                # Keep --setup alive until the bounded socket write has completed.
                self._reply(200)
                self.wfile.flush()
            finally:
                st.finished.set()


def prompt_in_browser(
    reason: str = "",
    username_hint: str = "",
    account_hint: str = "",
    timeout_s: int = DEFAULT_TIMEOUT_S,
    open_browser: bool = True,
) -> Credential | None:
    """验证并原子保存后返回凭据；超时、已有会话或未能打开页面则返回 None。"""
    from . import deployment

    if not open_browser or os.environ.get("MAIL_MCP_NO_BROWSER") == "1" or timeout_s <= 0:
        return None
    if not _prompt_lock.acquire(blocking=False):
        return None
    try:
        existing = load_credential()
        try:
            current = checked_config(existing).to_dict()
        except ProfileChanged:
            current = {}
            reason = RELOGIN
        with _PromptServer(
            timeout_s,
            username_hint=username_hint or (existing.username if existing else ""),
            reason=reason,
            account_hint=account_hint,
            config=deployment.form_config(current),
        ) as httpd:
            audit("credential_prompt_opened")
            thread = threading.Thread(target=httpd.serve_forever, args=(0.05,), daemon=True)
            thread.start()
            try:
                try:
                    url = f"{httpd.origin}/?t={httpd.token}"
                    if getattr(sys, "frozen", False):
                        os.startfile(url)  # Windows default handler; never a BROWSER command.
                        opened = True
                    else:
                        opened = webbrowser.open(url, new=2)
                except (OSError, webbrowser.Error):
                    opened = False
                if opened:
                    httpd.wait_for_submission()
            finally:
                with httpd.commit_lock:
                    httpd.finished.set()  # 超时后仍在进行的验证不得再保存
                httpd.shutdown()
                thread.join()
            audit("credential_prompt_submitted" if httpd.result else "credential_prompt_abandoned")
            return httpd.result
    except OSError:
        audit("credential_prompt_unavailable")
        return None
    finally:
        _prompt_lock.release()


def prompt_result_dict(cred: Credential | None, url_hint: str | None = None) -> dict[str, Any]:
    """把录入结果转成**脱敏**的返回结构(绝不含密码)。"""
    if cred is None:
        return {
            "ok": False,
            "status": "cancelled",
            "message": "未收到凭据(超时或用户取消)。可再次调用本工具重试。",
        }
    return {
        "ok": True,
        "status": "saved",
        "message": "凭据已加密保存。",
        "credential": cred.to_public_dict(),
    }
