# mail-mcp 独立项目修改（Apache-2.0）：默认数据目录隔离与独占临时文件原子替换。
"""数据目录与安全写入工具。

默认使用 %APPDATA%\\mail-mcp\\，不自动查找或迁移旧项目数据。
凭据文件仅存 DPAPI 密文,任何日志/返回值都不得包含明文。
"""

from __future__ import annotations

import os
import sys
import tempfile
import time

APP_DIR_NAME = "mail-mcp"


def prepare_frozen_environment() -> None:
    """Run before TLS imports. Keep system trust, proxy routing and MAIL_MCP_HOME."""
    if not getattr(sys, "frozen", False):
        return
    for key in (
        "EXMCP_HOME", "BROWSER", "OPENSSL_CONF", "OPENSSL_CONF_INCLUDE", "OPENSSL_MODULES",
        "OPENSSL_ENGINES", "SSLKEYLOGFILE", "SSL_CERT_FILE", "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
    ):
        os.environ.pop(key, None)


def data_home() -> str:
    """返回数据根目录(自动创建)。"""
    base = os.environ.get("MAIL_MCP_HOME")
    if not base:
        appdata = os.environ.get("APPDATA") or os.path.expanduser("~")
        base = os.path.join(appdata, APP_DIR_NAME)
    os.makedirs(base, exist_ok=True)
    return base


def path_in_home(name: str) -> str:
    return os.path.join(data_home(), name)


def atomic_write_bytes(path: str, data: bytes, mode: int | None = 0o600) -> None:
    """同目录独占临时文件，写完再原子替换；失败不改动旧记录。"""
    tmp = tempfile.NamedTemporaryFile(dir=os.path.dirname(path), delete=False)
    try:
        with tmp:
            tmp.write(data)
            tmp.flush()
            os.fsync(tmp.fileno())
            if mode is not None:
                os.chmod(tmp.name, mode)
        os.replace(tmp.name, path)
    except BaseException:
        try:
            os.unlink(tmp.name)
        except FileNotFoundError:
            pass
        raise


def audit(line: str) -> None:
    """追加一条审计记录。只记动作与结果,绝不记密码/正文。"""
    try:
        p = path_in_home("audit.log")
        ts = time.strftime("%Y-%m-%dT%H:%M:%S")
        with open(p, "a", encoding="utf-8") as f:
            f.write(f"{ts}\t{line}\n")
    except Exception:
        pass
