"""Non-secret, fixed-location deployment policy. Never rewrite a saved profile."""

from __future__ import annotations

import json
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from types import MappingProxyType

from . import client

_NAME = "mail-mcp.json"
_LIMIT = 64 * 1024
_ROOT_KEYS = {"mode", "connection", "email_domains", "private_subjects"}
_EWS = {"domain", "service_endpoint", "version", "auth_type", "default_timezone"}
_SERVER = {"host", "port", "security"}
_SMTP = {"smtp_host", "smtp_port", "smtp_security"}
_FIELDS = _EWS | _SERVER | _SMTP | {"protocol", "smtp_enabled", "imap_sent"}


class DeploymentError(RuntimeError):
    """Only static messages may be displayed to the operator."""


@dataclass(frozen=True)
class Deployment:
    mode: str
    connection: Mapping[str, str | int | bool]
    email_domains: tuple[str, ...]
    private_subjects: tuple[str, ...]

    @property
    def managed(self) -> bool:
        return self.mode == "managed"


def _unique(pairs: list) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise DeploymentError("mail-mcp.json 含重复字段。")
    return result


def _strings(values: list) -> tuple[str, ...]:
    if not isinstance(values, list) or not all(
        isinstance(v, str) and v and v.isprintable() and v == v.strip() for v in values
    ):
        raise DeploymentError("邮箱域和密件规则必须是非空、无首尾空白的字符串组成的数组。")
    return tuple(values)


def _connection(data: dict, managed: bool) -> dict:
    if not isinstance(data, dict):
        raise DeploymentError("connection 必须是单个连接对象。")
    if not data and not managed:
        return {}
    protocol = data.get("protocol")
    if protocol not in ("ews", "imap", "pop3", "smtp"):
        raise DeploymentError("connection 需要指定 ews、imap、pop3 或 smtp 协议。")

    allowed = {"protocol"} | (_EWS if protocol == "ews" else _SERVER)
    if protocol == "imap":
        allowed.add("imap_sent")
    if protocol != "smtp":
        allowed.add("smtp_enabled")
        if data.get("smtp_enabled") is True:
            allowed.update(_SMTP)
    if data.keys() - allowed:
        raise DeploymentError("connection 含未知字段或与所选协议、配套 SMTP 开关不相符的字段。")
    for key, value in data.items():
        expected = {"smtp_enabled": bool, "port": int, "smtp_port": int}.get(key, str)
        if type(value) is not expected or (expected is str and value != value.strip()):
            raise DeploymentError("连接字段类型或格式错误，请检查字符串、整数端口和布尔开关。")

    if managed:
        if protocol == "ews" and not data.get("service_endpoint"):
            raise DeploymentError("受管 EWS 必须指定 HTTPS 服务地址，不允许自动发现。")
        if protocol != "ews" and not _SERVER <= data.keys():
            raise DeploymentError("受管连接必须指定服务器、端口和加密方式。")
        if data.get("smtp_enabled") and not _SMTP <= data.keys():
            raise DeploymentError("受管配套 SMTP 必须指定服务器、端口和加密方式。")

    # Validate partial interactive hints using the same parser as real submissions.
    # Placeholders are never returned, persisted or used for a connection.
    form = {"email": "user@example.invalid", "host": "prefill.invalid", **data}
    try:
        cfg = client.config_from_form(form)
    except client.FormError as exc:
        raise DeploymentError(str(exc)) from None
    fields = _FIELDS if managed else data.keys()
    return {key: getattr(cfg, key) for key in fields}


def load() -> Deployment:
    """Read beside the executable, never from cwd, a user data directory or _MEIPASS."""
    frozen = bool(getattr(sys, "frozen", False))
    try:
        root = Path(sys.executable).resolve().parent if frozen else Path(__file__).resolve().parents[1]
        with (root / _NAME).open("rb") as stream:
            raw = stream.read(_LIMIT + 1)
    except FileNotFoundError:
        if frozen:
            raise DeploymentError("程序同目录缺少必需的 mail-mcp.json。") from None
        return Deployment("interactive", MappingProxyType({}), (), ())
    except (OSError, RuntimeError):
        raise DeploymentError("无法读取 mail-mcp.json，请检查文件及权限。") from None
    if len(raw) > _LIMIT:
        raise DeploymentError("mail-mcp.json 不能超过 64 KiB。")
    return _parse(raw)


@lru_cache(maxsize=1)
def _parse(raw: bytes) -> Deployment:
    # Each subject still rechecks the file; only reuse a byte-identical, immutable result.
    try:
        obj = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique)
    except (ValueError, RecursionError):
        raise DeploymentError("mail-mcp.json 必须是有效的 UTF-8 JSON。") from None
    if not isinstance(obj, dict) or obj.keys() - _ROOT_KEYS or obj.get("mode") not in ("interactive", "managed"):
        raise DeploymentError("mail-mcp.json 含未知字段或未指定有效的 mode。")
    managed = obj["mode"] == "managed"
    domains = _strings(obj.get("email_domains", []))
    if managed and not domains:
        raise DeploymentError("受管模式至少需要指定一个邮箱域。")
    if any(not d.isascii() or "." not in d or ":" in d or len(d) > 252
           or not any(c.isalpha() for c in d) or not client._valid_host(d) for d in domains):
        raise DeploymentError("请填写完整邮箱域名，不要带 @、通配符、IP 地址或端口。")
    return Deployment(obj["mode"], MappingProxyType(_connection(obj.get("connection", {}), managed)),
                      tuple(d.lower() for d in domains), _strings(obj.get("private_subjects", [])))


def check(cfg: client.Config) -> Deployment:
    """Validate the actual candidate or stored snapshot, without applying defaults to it."""
    policy = load()
    if not isinstance(cfg, client.Config):
        raise DeploymentError("邮箱连接配置无效，请重新设置。")
    try:
        validated = client.config_from_form(cfg.to_dict())
    except client.FormError as exc:
        raise DeploymentError(str(exc)) from None
    for key in _FIELDS | {"email"}:
        actual, canonical = getattr(cfg, key), getattr(validated, key)
        if type(actual) is not type(canonical) or actual != canonical:
            raise DeploymentError("邮箱连接配置无效，请重新设置。")
    if policy.email_domains and cfg.email.rsplit("@", 1)[1].lower() not in policy.email_domains:
        raise DeploymentError("邮箱域不在管理员允许的范围内。")
    if policy.managed and any(getattr(cfg, k) != v for k, v in policy.connection.items()):
        raise DeploymentError("连接与受管配置不一致，请重新设置邮箱并验证。")
    return policy


def form_config(current: dict) -> dict:
    """Prefill only the local form. Do not merge partial hints into a saved route."""
    policy = load()
    email = current.get("email", "")
    if not isinstance(email, str) or (
        policy.email_domains and email.rpartition("@")[2].lower() not in policy.email_domains
    ):
        email = ""
    if policy.managed or (policy.connection and not current.get("email")):
        fields = policy.connection
    else:
        fields = {k: current[k] for k in _FIELDS if k in current}
    return {**fields, "email": email, "managed": policy.managed, "email_domains": list(policy.email_domains)}


def summary() -> dict:
    """No target addresses, account identifiers, terms or filesystem paths."""
    policy = load()
    return {"mode": policy.mode, "protocol": policy.connection.get("protocol"),
            "email_domain_count": len(policy.email_domains), "private_subject_count": len(policy.private_subjects)}
