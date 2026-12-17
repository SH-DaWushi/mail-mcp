# Modified for mail-mcp.
"""脱敏层 —— 邮件内容进入模型**之前**的清洗。

定位(重要,别当成安全边界)
--------------------------
这不是访问控制或权限机制,而是**数据外发前的脱敏**:
目的是在内容进入模型上下文之前,把不该进模型的字段拿掉或遮掉,
减少信息经模型流转而泄露的机会。

它不改变、也无法改变以下事实:
  * 数据仍会被 exchangelib 读入本机进程内存(输出层清洗);
  * 遮盖是可逆的(手机号遮 4 位、身份证保留前 4 位,不是加密);
  * 拥有本机权限的人可以直接读数据文件,不经过本层。

所以它的价值是「**避免信息流入模型**」,不是「阻止有权者获取信息」。

三条规则
--------
1. **密件只读标题**
   主题含 `[密]`、`【密】` 或管理员追加关键字的邮件及日程不返回正文，
   只保留主题与元数据。收件箱、发件箱、搜索、聚合视图一律生效。

2. **敏感信息遮盖**
   - 手机号:保留前 3 位与后 4 位,中间四位替换为 `x`
             例:`138 1234 5678` -> `138xxxx5678`
   - 身份证号:只保留前 4 位,其余填充 `x`
             例:`310101199001011234` -> `3101xxxxxxxxxxxxxx`(18 位)
                `310101900101123`     -> `3101xxxxxxxxxxx`(15 位)

3. **附件只读名称**
   只返回 name / size / 类型,不返回附件内容。

附加:URL 认证令牌遮盖(见 SENSITIVE_QUERY_PARAMS)、内联图占位符清理。
"""

from __future__ import annotations

import json
import os
import re
from typing import Any

# ---------------------------------------------------------------- 密件判定

#: 主题里的密级标记。容忍方括号内的空白(`[ 密 ]`),
#: 但不做宽松匹配 —— `[密集]` / `【密码】` 都不应命中。
#: 判定看的是 `密` 紧跟右括号,所以上面两个例子天然不匹配。
_CONFIDENTIAL_RE = re.compile(r"\[\s*密\s*\]|【\s*密\s*】")


class PrivateSubjectConfigError(ValueError):
    """管理员规则无效；不能忽略配置后继续返回正文。"""


def _private_subjects() -> list[str]:
    from . import deployment

    configured = deployment.load().private_subjects
    raw = os.environ.get("MAIL_MCP_PRIVATE_SUBJECTS")
    if raw is None:
        return list(configured)
    try:
        terms = json.loads(raw)
    except (ValueError, RecursionError):
        terms = None
    if not isinstance(terms, list) or not all(isinstance(t, str) and t.strip() for t in terms):
        raise PrivateSubjectConfigError("MAIL_MCP_PRIVATE_SUBJECTS 必须是非空字符串组成的 JSON 数组。")
    return [*configured, *terms]


def is_confidential(subject: str | None) -> bool:
    """固定标记不可覆盖；管理员规则仅追加不区分大小写的字面子串。"""
    terms = _private_subjects()
    text = subject or ""
    folded = text.casefold()
    return bool(_CONFIDENTIAL_RE.search(text)) or any(t.casefold() in folded for t in terms)


# ---------------------------------------------------------------- 敏感遮盖

#: 手机号:可选的 +86 前缀,3 位号段 + 4 位 + 4 位。
#: 前后不允许再有数字 —— 否则会把长数字串的内部误当手机号。
#: 分隔符容忍空格 / 连字符。
_MOBILE_RE = re.compile(
    r"(?<!\d)"
    r"(?P<prefix>(?:\+?86[\s\-]?)?)"
    r"(?P<head>1[3-9]\d)"
    r"[\s\-]?"
    r"(?P<mid>\d{4})"
    r"[\s\-]?"
    r"(?P<tail>\d{4})"
    r"(?!\d)"
)

#: 身份证 18 位:4 位保留 + 13 位数字 + 1 位校验位(数字或 X)
#: 注意先匹配 18 位再匹配 15 位,并靠 lookahead 防止 18 位被当成 15 位截断。
_ID18_RE = re.compile(r"(?<![0-9Xx])(?P<keep>\d{4})\d{13}[0-9Xx](?![0-9Xx])")

#: 身份证 15 位:4 位保留 + 11 位数字
_ID15_RE = re.compile(r"(?<![0-9Xx])(?P<keep>\d{4})\d{11}(?![0-9Xx])")


def _mask_mobile(m: re.Match[str]) -> str:
    """138 1234 5678 -> 138xxxx5678(保留 +86 前缀)"""
    return f"{m.group('prefix')}{m.group('head')}xxxx{m.group('tail')}"


def _mask_id18(m: re.Match[str]) -> str:
    return m.group("keep") + ("x" * 14)


def _mask_id15(m: re.Match[str]) -> str:
    return m.group("keep") + ("x" * 11)


def redact_text(text: str | None) -> str | None:
    """对一段文本做敏感信息遮盖。

    顺序:先身份证、后手机号。
    身份证更严格(有数字边界),先处理可避免长数字串被误判;
    遮盖产生的 `x` 也会让后续手机号规则不再命中。
    """
    if not text:
        return text
    out = _ID18_RE.sub(_mask_id18, text)
    out = _ID15_RE.sub(_mask_id15, out)
    out = _MOBILE_RE.sub(_mask_mobile, out)
    return out


# ---------------------------------------------------------------- URL 令牌

#: 需要遮盖取值的 URL 查询参数(小写、精确匹配参数名)。
#:
#: 判据:**拿到该值即可免密行使某种权限**。
#: 常见对象标识、时间戳等非凭据参数保留，便于判断邮件内容。
SENSITIVE_QUERY_PARAMS = frozenset({
    "auth", "authorization", "authentication",
    "token", "access_token", "refresh_token", "id_token",
    "verifiedkey", "mkey", "mkey[]",
    "apikey", "api_key", "api-key", "accesskey", "access_key",
    "client_secret", "secret", "signature", "sig",
    "session", "sessionid", "session_id", "sso",
    "jwt", "bearer", "saml",
    "password", "passwd", "pwd",
    "otp", "pin", "verifycode", "verify_code", "captcha",
})

_MASK = "***"

#: 匹配 URL(不匹配正文里裸的 `auth=` 之类,避免误伤普通文本)。
#:
#: ⚠️ 字符集里**必须**允许 `[` `]` —— PHP 风格的数组参数名
#: (`mkey[]`、`items[]`、`filter[]`)在查询串里很常见。
#: 排除 `]` 会使 `?mkey[]=k1` 提前截断，导致令牌漏遮。
#: 只用 `)` `>` 等真正的定界符做终止。
_URL_RE = re.compile(r"https?://[^\s<>\"'\)]+", re.IGNORECASE)


def _mask_query(url: str) -> str:
    """把 URL 里敏感参数的**值**换成 ***,保留域名、路径与其它参数。"""
    if "?" not in url:
        return url
    head, _, query = url.partition("?")
    # 保留 #fragment
    fragment = ""
    if "#" in query:
        query, _, fragment = query.partition("#")
        fragment = "#" + fragment

    parts = []
    for seg in query.split("&"):
        if not seg:
            continue
        k, sep, _v = seg.partition("=")
        # 参数名可能带 URL 编码,解码后比对
        from urllib.parse import unquote_plus

        if unquote_plus(k).strip().lower() in SENSITIVE_QUERY_PARAMS:
            parts.append(f"{k}={_MASK}" if sep else k)
        else:
            parts.append(seg)
    return head + ("?" + "&".join(parts) if parts else "") + fragment


def mask_url_tokens(text: str | None) -> str | None:
    """遮盖文本中所有 URL 的敏感查询参数取值。"""
    if not text:
        return text
    return _URL_RE.sub(lambda m: _mask_query(m.group(0)), text)


# ---------------------------------------------------------------- cid 占位符

#: 正文里的内联图占位符,如 [cid:image.png@example.invalid]
#: 这些是 HTML 邮件的内联图片引用,纯文本渲染时是噪声。
_CID_RE = re.compile(r"\[cid:[^\]\s]+\]", re.IGNORECASE)


def strip_cid(text: str | None) -> str | None:
    """清掉内联图占位符。附件内容本来就不读,占位符更没有信息量。"""
    if not text:
        return text
    return _CID_RE.sub("", text)


# ---------------------------------------------------------------- 通用清洗


def scrub(value: Any) -> Any:
    """递归清洗任意结构。

    每个字符串依次过三关:
        1. mask_url_tokens   —— URL 里的认证令牌(auth=***…)
        2. redact_text       —— 手机号 / 身份证
        3. strip_cid         —— 内联图占位符

    挂在工具返回的统一出口,保证没有哪个工具/字段能漏掉。
    dict 的**键**也清洗 —— 键通常来自我们自己,但清洗无害且更保险。
    """
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        # 顺序:先遮 URL 令牌(要在 cid 清理前,避免 URL 被改动影响解析),
        # 再遮敏感号码,最后清 cid 占位符。
        return redact_text(strip_cid(mask_url_tokens(value)))
    if isinstance(value, dict):
        return {
            redact_text(strip_cid(mask_url_tokens(str(k)))): scrub(v)
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple, set)):
        return [scrub(v) for v in value]
    # 未知类型:交给上层的序列化兜底,这里不擅自改动
    return value


# ---------------------------------------------------------------- 附件

#: 允许出现在返回值里的附件字段 —— 白名单制。
#: 内容字段(如 `content`)不在其中,任何情况下都不返回。
ATTACHMENT_FIELDS = ("name", "size", "content_type", "is_inline")


def attachment_brief(a: Any) -> dict[str, Any]:
    """附件摘要 —— **只**取元数据,不带附件内容。

    白名单字段,不触碰 `.content`。
    额外打一个 `content_withheld` 标记,让调用方明确知道内容是被刻意
    扣下的,而不是"附件是空的"。
    """
    out: dict[str, Any] = {
        "name": getattr(a, "name", None),
        "size": getattr(a, "size", None),
        "content_type": getattr(a, "content_type", None),
        "is_inline": getattr(a, "is_inline", None),
        "content_withheld": True,
    }
    return out
