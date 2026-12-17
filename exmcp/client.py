# Modified by mail-mcp: validated profiles, credential-bound connections and read-only EWS probes.
"""Exchange 连接层 —— Autodiscover、认证、只读查询。

设计要点
--------
* 只读闸门在 import 时就装好(`readonly.install()`),任何连接都逃不掉。
* 域名自发现:仅在邮箱域内通过 HTTPS 发现;也支持直接指定
  service_endpoint 绕过发现(内网常有 autodiscover 记录不对外的情况)。
* 密码失效识别:401 / UnauthorizedError → 抛 `CredentialExpired`,
  由上层工具转成 need_credential,让用户重新录入,**不自动重试**。
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import sys
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlsplit

from . import credentials, readonly
from .credentials import Credential
from .paths import atomic_write_bytes, audit, path_in_home

# 闸门必须在任何连接建立之前装好
readonly.install()

CONFIG_FILE = "config.json"

#: 仅供清理旧缓存，不再把邮箱写入独立缓存。
AD_CACHE_FILE = "autodiscover.json"


class ExchangeError(RuntimeError):
    """Exchange 相关错误的基类。"""


class ConfigMissing(ExchangeError):
    """还没配置邮箱地址，可用 setup_credential 一并设置。"""


class CredentialMissing(ExchangeError):
    """没有可用凭据,需要用户录入。"""


class CredentialExpired(ExchangeError):
    """凭据被服务端拒绝(密码改了/过期/被锁)。需要用户重新录入。"""


class ConnectionFailed(ExchangeError):
    """连不上或协议层失败(通常是配置问题,不是密码问题)。"""


class FormError(ValueError):
    """仅限静态提示，可在录入页显示，禁止拼接原始输入。"""


# ---------------------------------------------------------------- 配置


@dataclass
class Config:
    """工具配置。账号/密码**不在此文件**,只在 DPAPI 凭据库里。"""

    #: 邮箱地址(也用作 Autodiscover 的探测输入)
    email: str = ""
    #: 域,用于把 `user` 补成 `DOMAIN\\user`
    domain: str = ""
    #: 直接指定 EWS 端点则跳过 Autodiscover,如
    #: https://mail.example.com/EWS/Exchange.asmx
    service_endpoint: str = ""
    #: 显式 Exchange 版本,如 "Exchange2016";留空则探测
    version: str = ""
    #: 认证方式: NTLM / basic / digest
    auth_type: str = "NTLM"
    #: 默认时区(IANA 名,如 Asia/Shanghai)。
    #:
    #: ★ 中文版 Exchange 会把时区名返回成**本地化字符串**(「中国标准时间」),
    #:   而 exchangelib 的 EWSTimeZone 是 ZoneInfo 子类,只认 IANA / MS ID,
    #:   解析这种名字会抛 `UnknownTimeZone: No time zone found with key 中国标准时间`。
    #:   显式指定 default_timezone 可绕开这次解析。
    #:   留空则用本机时区。
    default_timezone: str = ""
    #: 优先收件箱名称(多语言环境用)
    inbox_name: str = "收件箱"
    sent_name: str = "已发送邮件"
    calendar_name: str = "日历"
    #: 单次查询返回上限
    max_items: int = 50
    protocol: str = "ews"
    host: str = ""
    port: int = 0
    security: str = "ssl"
    smtp_enabled: bool = False
    smtp_host: str = ""
    smtp_port: int = 465
    smtp_security: str = "ssl"
    imap_sent: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Config":
        known = {k: v for k, v in (d or {}).items() if k in cls.__dataclass_fields__}
        return cls(**known)


def config_path() -> str:
    return path_in_home(CONFIG_FILE)


_UNSET = object()


def load_config(cred: Credential | None | object = _UNSET) -> Config:
    """显式传入 None 也代表确定的快照；不二次读取另一份凭据。"""
    if cred is _UNSET:
        cred = credentials.load_credential()
    profile = getattr(cred, "profile", None)
    if isinstance(profile, dict) and profile:
        return Config.from_dict(profile)
    p = config_path()
    if not os.path.exists(p):
        return Config()
    try:
        with open(p, encoding="utf-8") as f:
            d = json.load(f)
        # 兼容旧结构:曾把邮箱放在 mailbox 下
        if "email" not in d and "mailbox" in d:
            d["email"] = d.pop("mailbox")
        return Config.from_dict(d)
    except Exception:
        return Config()


def save_config(cfg: Config) -> str:
    p = config_path()
    atomic_write_bytes(
        p, json.dumps(cfg.to_dict(), ensure_ascii=False, indent=2).encode("utf-8")
    )
    audit("config_saved")
    return p


def config_exists() -> bool:
    return os.path.exists(config_path())


_PORTS = {
    "imap": {"ssl": 993, "starttls": 143},
    "pop3": {"ssl": 995, "starttls": 110},
    "smtp": {"ssl": 465, "starttls": 587},
}
_VERSIONS = ("Exchange2010", "Exchange2010_SP1", "Exchange2013", "Exchange2013_SP1",
             "Exchange2016", "Exchange2019")


def _valid_host(host: str) -> bool:
    if not host or len(host) > 253 or "%" in host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    return not re.fullmatch(r"[0-9.]+", host) and all(
        re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label)
        for label in host.split(".")
    )


def validate_endpoint(url: str) -> None:
    """空值表示按邮箱域发现；禁止 URL 内的凭据、参数及非 TLS 端点。"""
    if url == "":
        return
    if isinstance(url, str) and not re.search(r"[\s\x00-\x1f\x7f\\?#]", url):
        try:
            parts = urlsplit(url)
            if (parts.scheme == "https" and parts.username is None
                    and _valid_host(parts.hostname or "") and not parts.netloc.endswith(":")
                    and parts.port != 0):
                return
        except ValueError:
            pass
    raise FormError("请填写有效的 HTTPS EWS 地址，勿包含账号、密码或查询参数。")


def config_from_form(data: dict) -> Config:
    """只读取当前协议需要的配置字段；账号与密码由凭据层单独处理。"""
    if not isinstance(data, dict):
        raise FormError("请检查邮箱配置格式。")

    def text(key: str, default: str = "") -> str:
        value = data.get(key, default)
        if not isinstance(value, str) or len(value) > 1024 or not value.isprintable():
            raise FormError("配置字段格式无效，请检查长度及控制字符。")
        return value.strip()

    def server(protocol: str, prefix: str = "") -> tuple[str, int, str]:
        host = text(prefix + "host")
        if not _valid_host(host):
            raise FormError("请填写有效的邮件服务器主机名或 IP 地址，不要带协议或端口。")
        security = text(prefix + "security", "ssl").lower()
        if security not in _PORTS[protocol]:
            raise FormError("加密方式仅支持 SSL/TLS 或 STARTTLS。")
        port = data.get(prefix + "port", "")
        if port == "":
            port = _PORTS[protocol][security]
        elif isinstance(port, str) and re.fullmatch(r"[0-9]{1,5}", port):
            port = int(port)
        if type(port) is not int or not 1 <= port <= 65535:
            raise FormError("请填写 1 到 65535 之间的整数端口。")
        return host, port, security

    cfg = Config(email=text("email"), protocol=text("protocol", "ews").lower())
    local, _, domain = cfg.email.partition("@")
    if (not re.fullmatch(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}", local)
            or local.startswith(".") or local.endswith(".") or ".." in local
            or "." not in domain or not _valid_host(domain) or len(cfg.email) > 254):
        raise FormError("请填写完整的邮箱地址，例如 user@example.com。")
    if cfg.protocol == "ews":
        cfg.service_endpoint = text("service_endpoint")
        validate_endpoint(cfg.service_endpoint)
        cfg.domain = text("domain")
        if cfg.domain and not _valid_host(cfg.domain):
            raise FormError("请检查 Exchange 域名。")
        cfg.version = text("version")
        if cfg.version and cfg.version not in _VERSIONS:
            raise FormError("不支持此 Exchange 版本，请重新选择或留空自动检测。")
        auth = text("auth_type", "NTLM").lower()
        if auth not in ("ntlm", "basic", "digest"):
            raise FormError("Exchange 认证方式仅支持 NTLM、Basic 或 Digest。")
        cfg.auth_type = "NTLM" if auth == "ntlm" else auth
        cfg.default_timezone = text("default_timezone")
        if cfg.default_timezone:
            from zoneinfo import ZoneInfo
            try:
                ZoneInfo(cfg.default_timezone)
            except (ValueError, KeyError, OSError):
                raise FormError("请使用有效的 IANA 时区名，例如 Asia/Shanghai。") from None
    elif cfg.protocol in _PORTS:
        cfg.host, cfg.port, cfg.security = server(cfg.protocol)
        if cfg.protocol == "imap":
            cfg.imap_sent = text("imap_sent")
    else:
        raise FormError("请选择 EWS、IMAP、POP3 或 SMTP。")
    if cfg.protocol != "smtp":
        enabled = data.get("smtp_enabled", False)
        if isinstance(enabled, str):
            enabled = enabled.lower()
            if enabled not in ("", "0", "1", "false", "true", "off", "on"):
                raise FormError("请检查配套 SMTP 开关。")
            enabled = enabled in ("1", "true", "on")
        if type(enabled) is not bool:
            raise FormError("请检查配套 SMTP 开关。")
        cfg.smtp_enabled = enabled
        if enabled:
            cfg.smtp_host, cfg.smtp_port, cfg.smtp_security = server("smtp", "smtp_")
    return cfg


# ---------------------------------------------------------------- 连接


def _auth_type_const(name: str) -> str:
    from exchangelib import BASIC, DIGEST, NTLM

    return {"NTLM": NTLM, "basic": BASIC, "digest": DIGEST}.get(
        (name or "NTLM").strip(), NTLM
    )


def _parse_version(name: str) -> Any:
    """把配置里的版本名转成 exchangelib 的 Version 对象。

    注意:exchangelib.version 里的 EXCHANGE_2016 等常量是 **Build**,
    不是 Version。直接丢给 Configuration 会抛 InvalidTypeError ——
    必须再用 Version(build) 包一层。
    """
    if not name:
        return None
    from exchangelib.version import (
        EXCHANGE_2010,
        EXCHANGE_2010_SP1,
        EXCHANGE_2013,
        EXCHANGE_2013_SP1,
        EXCHANGE_2016,
        EXCHANGE_2019,
        Version,
    )

    build = {
        "Exchange2010": EXCHANGE_2010,
        "Exchange2010_SP1": EXCHANGE_2010_SP1,
        "Exchange2013": EXCHANGE_2013,
        "Exchange2013_SP1": EXCHANGE_2013_SP1,
        "Exchange2016": EXCHANGE_2016,
        "Exchange2019": EXCHANGE_2019,
    }.get(name)
    if build is None:
        raise ExchangeError(
            f"未知的 Exchange 版本 {name!r}。可选:"
            "Exchange2010/Exchange2010_SP1/Exchange2013/Exchange2013_SP1/"
            "Exchange2016/Exchange2019"
        )
    return Version(build)


def clear_cache() -> None:
    """清掉 Autodiscover 缓存(端点变更后调用)。"""
    p = path_in_home(AD_CACHE_FILE)
    if os.path.exists(p):
        os.remove(p)


class ReadOnlyGuardTripped(ExchangeError):
    """只读闸门在连接阶段拦下了某个操作。

    这通常意味着**白名单漏登记了某个只读操作**,而不是真有写操作 ——
    因为我们的代码根本不会发起写请求。

    刻意与 ConnectionFailed 分开:若混为一谈,排查时会被误导到
    "网络/认证有问题"的方向,而真正的原因是闸门太严。
    """


def classify_connect_error(e: Exception) -> ExchangeError:
    """把 exchangelib 的异常翻译成本工具的语义错误。

    关键:区分「密码不对」和「连不上」—— 前者要用户重录密码,
    后者重录密码没用,只会白折腾用户。

    另外把「闸门拦截」单独拎出来:那是配置缺陷,不是网络问题。
    """
    from exchangelib.errors import (
        AutoDiscoverFailed, ErrorAccountDisabled, ErrorPasswordChangeRequired,
        ErrorPasswordExpired, UnauthorizedError,
    )
    # 不转述服务端文本、URL、SOAP 或底层异常；它们可能包含认证信息。
    inner = e
    for _ in range(5):
        if isinstance(inner, readonly.ReadOnlyViolation):
            return ReadOnlyGuardTripped("只读闸门拒绝了该操作。")
        if (isinstance(inner, (UnauthorizedError, ErrorAccountDisabled,
                               ErrorPasswordChangeRequired, ErrorPasswordExpired))
                or getattr(getattr(inner, "response", None), "status_code", None) == 401
                or re.search(r"\b(?:HTTP(?:/\d\.\d)?\s+401|401 Unauthorized|Unauthorized)\b", str(inner), re.I)):
            return CredentialExpired("Exchange 拒绝了登录凭据，请检查账号和密码。")
        nxt = getattr(inner, "__cause__", None) or getattr(inner, "__context__", None)
        if nxt is None or nxt is inner:
            break
        inner = nxt
    if isinstance(e, AutoDiscoverFailed):
        return ConnectionFailed("自动发现失败，请直接指定可信的 HTTPS EWS 地址。")
    return ConnectionFailed("Exchange 连接或只读查询失败，请检查服务地址、证书和读取权限。")


#: 中文 Windows 时区显示名 -> IANA。中文版 Exchange 会把这类本地化字符串
#: 塞进 TimeZoneDefinition / 事件的 start_timezone 字段,exchangelib 默认表认不出。
#: 注册进它的映射表,让**读取**侧遇到也能正确解析(不只靠本地时区兜底)。
_CN_TZ_TO_IANA = {
    "中国标准时间": "Asia/Shanghai",
    "中国夏令时": "Asia/Shanghai",
    "UTC": "UTC",
    "协调世界时": "UTC",
}


def _patch_timezone_maps() -> None:
    """把中文本地化时区名注册进 exchangelib 的转换表。幂等,失败不致命。"""
    try:
        from exchangelib.winzone import MS_TIMEZONE_TO_IANA_MAP

        for cn, iana in _CN_TZ_TO_IANA.items():
            MS_TIMEZONE_TO_IANA_MAP.setdefault(cn, iana)
    except Exception:
        pass


def _resolve_timezone(name: str) -> Any:
    """把 IANA 时区名解析成 EWSTimeZone。留空则用本机时区。

    见 Config.default_timezone 的说明:中文版 Exchange 返回本地化时区名,
    必须在这里显式给一个能解析的时区,否则日历查询会 UnknownTimeZone。
    """
    from exchangelib import EWSTimeZone

    if not name:
        return EWSTimeZone.localzone()
    try:
        from zoneinfo import ZoneInfo

        return EWSTimeZone.from_timezone(ZoneInfo(name))
    except Exception as e:
        raise ExchangeError(
            f"无法解析时区 {name!r}: {e}。请用 IANA 名,如 Asia/Shanghai"
        ) from e


def check_binding(cfg: Config, cred: Credential | None) -> None:
    """验证原连接，绝不把现有凭据改绑到部署文件指定的新服务器。"""
    from . import deployment

    if not cfg.email:
        raise ConfigMissing("尚未配置邮箱地址。")
    if not cred or not cred.username or not cred.password:
        raise CredentialMissing("尚未保存该邮箱的登录凭据。")
    if any(c in value for value in (cred.username, cred.password, cred.domain) for c in "\r\n\0"):
        raise CredentialMissing("登录凭据含无效控制字符。")
    profile = getattr(cred, "profile", None)
    if profile and (not isinstance(profile, dict) or Config.from_dict(profile) != cfg):
        raise ConnectionFailed("连接配置与凭据不匹配，请重新录入。")
    policy = deployment.check(cfg)
    if not profile and (policy.managed or getattr(sys, "frozen", False)
                        or cfg.protocol != "ews" or cfg.smtp_enabled or cfg != load_config(cred)):
        raise ConnectionFailed("凭据未绑定到允许的连接，请重新录入。")
    if profile and cred.domain != cfg.domain:
        raise ConnectionFailed("登录域与绑定配置不匹配，请重新录入。")


def _discover_endpoint(email: str, login: Any) -> str:
    """直接调用只读发现协议，不读写 exchangelib 的域缓存，不跟随重定向。"""
    from exchangelib import Configuration
    from exchangelib.autodiscover.protocol import AutodiscoverProtocol
    from exchangelib.errors import AutoDiscoverFailed

    domain = email.rsplit("@", 1)[-1].lower()
    if not _valid_host(domain) or "." not in domain:
        raise AutoDiscoverFailed("邮箱域名无效。")
    for host in ("autodiscover." + domain, domain):
        protocol = AutodiscoverProtocol(config=Configuration(
            service_endpoint=f"https://{host}/autodiscover/autodiscover.svc", credentials=login,
        ))
        try:
            result = protocol.get_user_settings(user=email, settings=["external_ews_url", "internal_ews_url"])
            result.raise_errors()
            if result.redirect_address or result.redirect_url:
                raise AutoDiscoverFailed("请直接指定可信的 EWS 地址。")
            endpoint = result.ews_url or result.user_settings.get("internal_ews_url")
            if not endpoint:
                continue
            validate_endpoint(endpoint)
            target = urlsplit(endpoint).hostname
            if target == domain or target.endswith("." + domain):
                return endpoint
            raise AutoDiscoverFailed("发现的地址与邮箱域不匹配。")
        except Exception as exc:
            error = classify_connect_error(exc)
            if not isinstance(error, ConnectionFailed):
                raise error from None
            if isinstance(exc, (AutoDiscoverFailed, FormError)):
                break
        finally:
            protocol.close()
    raise AutoDiscoverFailed("未发现可信的 EWS 地址。")


def connect_candidate(cfg: Config, cred: Credential) -> Any:
    """只用传入的候选值。强制一次 FindItem，只看是否存在，不读取正文。"""
    from exchangelib import Account, Configuration, Credentials

    check_binding(cfg, cred)
    if cfg.protocol != "ews":
        raise ConnectionFailed("此连接仅支持 EWS。")
    readonly.install()
    _patch_timezone_maps()
    try:
        login = Credentials(username=cred.as_ntlm_username(), password=cred.password)
        endpoint = cfg.service_endpoint or _discover_endpoint(cfg.email, login)
        validate_endpoint(endpoint)
        protocol_cfg = Configuration(
            service_endpoint=endpoint, credentials=login,
            auth_type=_auth_type_const(cfg.auth_type), version=_parse_version(cfg.version),
        )
        account = Account(
            primary_smtp_address=cfg.email, config=protocol_cfg, autodiscover=False,
            access_type="delegate", default_timezone=_resolve_timezone(cfg.default_timezone),
        )
        # 不能只构造 Account，也不能仅用 exists() 计数：exchangelib 可能把
        # 服务端异常作为查询结果返回。空收件箱算成功，异常项不能算成功。
        for item in account.inbox.all().only("id")[:1]:
            if isinstance(item, Exception):
                raise item
        return account
    except (CredentialExpired, ReadOnlyGuardTripped):
        raise
    except Exception as exc:
        raise classify_connect_error(exc) from None


def connect(cfg: Config | None = None, cred: Credential | None | object = _UNSET) -> Any:
    """旧入口自行记账；显式传入同一快照时，由调用方在查询结束后记账。"""
    standalone = cred is _UNSET
    if standalone:
        cred = credentials.load_credential()
    bound = load_config(cred)
    if cred and not cred.profile and credentials.load_credential() != cred:
        raise CredentialMissing("凭据已变更，请重新验证。")
    if cfg is not None and cfg != bound:
        raise ConnectionFailed("连接配置已变更，请重新录入。")
    try:
        account = connect_candidate(bound, cred)
    except CredentialExpired:
        if standalone:
            credentials.mark_failure(cred)
            audit("connect_failed reason=credential_expired")
        raise
    if standalone:
        credentials.mark_success(cred)
        audit("connect_ok")
    return account


# ---------------------------------------------------------------- 工具函数


def local_zone() -> Any:
    """本机时区,返回 **ZoneInfo**(而非 `astimezone()` 那种 `datetime.timezone`)。

    ★ 为什么必须这样(实测踩实):
        `datetime.now().astimezone().tzinfo` 是 `datetime.timezone`,
        它在中文 Windows 上 `tzname(None)` 返回**本地化字符串「中国标准时间」**。
        exchangelib 的 `EWSTimeZone.from_datetime()` 对这类对象正是走
        `cls(tz.tzname(None))` 分支 -> `ZoneInfo("中国标准时间")` -> FileNotFoundError
        -> `UnknownTimeZone: No time zone found with key 中国标准时间`。

        凡是把这个时区对象塞进 `Q(start__lt=<datetime>)` 的地方都会炸。
        ZoneInfo 有正确的 `.key`(如 Asia/Shanghai),exchangelib 认。
    """
    try:
        import tzlocal

        tz = tzlocal.get_localzone()
        if tz is not None and getattr(tz, "key", None):
            return tz
    except Exception:
        pass
    try:
        from zoneinfo import ZoneInfo

        return ZoneInfo("Asia/Shanghai")  # 兜底:本工具面向中文环境
    except Exception:
        return timezone.utc


def ensure_aware(dt: datetime | None) -> datetime | None:
    """补齐时区,避免 EWS 拒收 naive datetime。

    刻意不用 `dt.astimezone()` —— 见 local_zone() 的说明,
    它产出的 tzinfo 会让 exchangelib 解析失败。
    """
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=local_zone())
    # 已带时区但可能是 datetime.timezone(本地化 tzname)—— 换成 ZoneInfo
    if type(dt.tzinfo).__name__ == "timezone":
        return dt.replace(tzinfo=local_zone())
    return dt


def parse_dt(s: str | None) -> datetime | None:
    """解析 ISO 日期/时间。支持 `2026-01-31` 与完整 ISO 串。

    结果一律挂 ZoneInfo 时区(而非 astimezone() 的隐式时区)。
    """
    if not s:
        return None
    s = s.strip()
    tz = local_zone()
    for fmt in ("%Y-%m-%d", "%Y/%m/%d", "%Y-%m-%d %H:%M", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=tz)
        except ValueError:
            continue
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError as e:
        raise ExchangeError(f"无法解析时间 {s!r},请用 YYYY-MM-DD 或 ISO 格式") from e
    # 走 ensure_aware 兜底:fromisoformat 产出的 tzinfo 可能是
    # datetime.timezone(如 'Z' -> UTC),那同样会让 exchangelib 炸。
    return ensure_aware(dt)


def parse_dt_end(s: str | None) -> datetime | None:
    """解析**区间终点**。语义:给定的那一天要**含在内**。

    ★ 与 parse_dt 的区别(实测踩实):
        parse_dt('2026-11-04')  -> 2026-11-04T00:00:00   (该日**零点**)
        用作 until 时,`__lte` 会把这天**全天**的数据排除掉 ——
        当天收到的邮件/当天的会议全部漏掉,而文档承诺的是"含当天"。

    所以区间终点若是**纯日期**(未给时间),推进到当天末尾 23:59:59.999999。
    若用户显式给了时间(如 '2026-11-04 12:00'),则尊重该时刻。
    """
    if not s:
        return None
    raw = s.strip()
    dt = parse_dt(raw)
    if dt is None:
        return None
    # 纯日期(无时间部分)才推进到当天末尾
    has_time = any(c in raw for c in (":", "T")) or " " in raw
    if not has_time:
        dt = dt.replace(hour=23, minute=59, second=59, microsecond=999999)
    return dt


def fmt_dt(dt: datetime | None) -> str | None:
    """统一输出为带偏移的 ISO 串,**转成本地时区**便于阅读。

    EWS 回传的多是 UTC;直接透传会让用户自己心算 +8。
    这里一律转成本地时区渲染(偏移量随之显示为 +08:00)。
    """
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=local_zone())
    else:
        dt = dt.astimezone(local_zone())
    return dt.isoformat(timespec="seconds")


def default_window(days: int = 7) -> tuple[datetime, datetime]:
    """默认查询窗口:最近 N 天到现在。"""
    now = datetime.now(local_zone())
    return now - timedelta(days=days), now


def resolve_window(
    since: str | None, until: str | None, days: int = 7
) -> tuple[datetime, datetime]:
    """解析时间窗,**只补缺失的那一端**,不丢弃用户已给的值。

    ★ 实测踩实:早前写成 `if start is None or end is None: 用默认窗口`,
      结果是「只给 since」时把用户给的下界整个丢掉,换成"最近 N 天" ——
      用户要 11 月以来的数据,却拿到最近 7 天,而且看不出哪里错了。

    规则:
        两端都给   -> 用给的(until 含当天)
        只给 since -> since ~ 现在
        只给 until -> (until - days) ~ until
        都不给     -> 最近 days 天
    """
    start = ensure_aware(parse_dt(since))
    end = ensure_aware(parse_dt_end(until))

    if start is not None and end is not None:
        return start, end
    now = datetime.now(local_zone())
    if start is not None:
        return start, now
    if end is not None:
        return end - timedelta(days=days), end
    return default_window(days)


def resolve_folder(account: Any, name: str, fallback_attr: str) -> Any:
    """仅未指定名称时使用默认文件夹，显式名称找不到或重名时拒绝读取。"""
    if not name:
        return getattr(account, fallback_attr)
    matches = [f for f in account.root.walk() if f.name == name]
    if len(matches) != 1:
        raise ExchangeError("未找到唯一匹配的邮件文件夹。")
    return matches[0]


def folder_label(folder: Any) -> str:
    try:
        return folder.name or folder.absolute or "?"
    except Exception:
        return "?"
