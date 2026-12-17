# Modified for mail-mcp: multi-protocol setup and local branding (Apache-2.0).
"""Render a self-contained form for the connector's loopback server."""
from __future__ import annotations

import base64
import json
from html import escape
from pathlib import Path
from string import Template

_ASSETS = Path(__file__).with_name('assets')
# Never serialize arbitrary configuration: it could contain secrets.
_FIELDS = ('protocol', 'email', 'host', 'port', 'security', 'imap_sent',
           'smtp_enabled', 'smtp_host', 'smtp_port', 'smtp_security',
           'domain', 'service_endpoint', 'version', 'auth_type', 'default_timezone')


def _logo() -> str:
    for name, mime in [('logo.png', 'image/png'), ('logo.svg', 'image/svg+xml')]:
        try:
            data = (_ASSETS / name).read_bytes()
        except OSError:
            continue
        if data:
            # Use an image context, never inline markup supplied by the operator.
            encoded = base64.b64encode(data).decode('ascii')
            return f'<img alt="mail-mcp" src="data:{mime};base64,{encoded}">'
    return 'mail-mcp'


def form_html(*, token: str, username_hint: str = '', reason: str = '',
              account_hint: str = '', config: dict | None = None) -> str:
    cfg = config or {}
    initial = {key: cfg[key] for key in _FIELDS if cfg.get(key) is not None}
    template = Template((_ASSETS / 'form.html').read_text(encoding='utf-8'))
    return template.substitute(
        styles=(_ASSETS / 'form.css').read_text(encoding='utf-8'),
        script=(_ASSETS / 'form.js').read_text(encoding='utf-8'),
        logo=_logo(), token=escape(token), reason=escape(reason or ''),
        initial=escape(json.dumps(initial, ensure_ascii=False)),
        username=escape(username_hint or ''),
        account=escape(account_hint or '邮箱地址或企业登录名'),
    )
