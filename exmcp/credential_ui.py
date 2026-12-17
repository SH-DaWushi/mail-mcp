# Modified for mail-mcp: multi-protocol setup and local branding (Apache-2.0).
"""Render a self-contained form for the connector's loopback server."""
from __future__ import annotations

import base64
import json
import re
import sys
from html import escape
from pathlib import Path
from string import Template

_ASSETS = Path(__file__).with_name('assets')
if getattr(sys, 'frozen', False):
    # Build-generated constants. Missing embedded assets must not fall back to disk.
    from _mail_mcp_assets import ASSETS as _EMBEDDED
else:
    _EMBEDDED = None
_MAX_LOGO_BYTES = 1024 * 1024
# Never serialize arbitrary configuration: it could contain secrets.
_FIELDS = ('protocol', 'email', 'host', 'port', 'security', 'imap_sent',
           'smtp_enabled', 'smtp_host', 'smtp_port', 'smtp_security',
           'domain', 'service_endpoint', 'version', 'auth_type', 'default_timezone',
           'managed', 'email_domains')


def _template(name: str) -> str:
    if _EMBEDDED is not None:
        return _EMBEDDED[name].decode('utf-8')
    return (_ASSETS / name).read_text(encoding='utf-8')


def _logo() -> str:
    # Only images may be overridden beside the executable, never the page or script.
    roots = [_ASSETS] if _EMBEDDED is None else []
    if getattr(sys, 'frozen', False):
        roots.insert(0, Path(sys.executable).parent)
    for root in roots:
        for name, mime in [('logo.png', 'image/png'), ('logo.svg', 'image/svg+xml')]:
            try:
                with (root / name).open('rb') as image:
                    data = image.read(_MAX_LOGO_BYTES + 1)
            except OSError:
                continue
            if len(data) > _MAX_LOGO_BYTES:
                continue
            # Skip obvious format mismatches. Do not parse or inline operator XML:
            # the browser must only ever see it as an image in a data URL.
            if mime == 'image/png' and not data.startswith(b'\x89PNG\r\n\x1a\n'):
                continue
            if mime == 'image/svg+xml' and not re.search(rb'<svg[\s/>]', data[:4096]):
                continue
            encoded = base64.b64encode(data).decode('ascii')
            return f'<img alt="mail-mcp" src="data:{mime};base64,{encoded}">'
    if _EMBEDDED is not None:
        encoded = base64.b64encode(_EMBEDDED['logo.svg']).decode('ascii')
        return f'<img alt="mail-mcp" src="data:image/svg+xml;base64,{encoded}">'
    return 'mail-mcp'


def form_html(*, token: str, username_hint: str = '', reason: str = '',
              account_hint: str = '', config: dict | None = None) -> str:
    cfg = config or {}
    initial = {key: cfg[key] for key in _FIELDS if cfg.get(key) is not None}
    template = Template(_template('form.html'))
    return template.substitute(
        styles=_template('form.css'),
        script=_template('form.js'),
        logo=_logo(), token=escape(token), reason=escape(reason or ''),
        initial=escape(json.dumps(initial, ensure_ascii=False)),
        username=escape(username_hint or ''),
        account=escape(account_hint or '邮箱地址或企业登录名'),
    )
