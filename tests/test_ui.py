"""Offline checks. Set MAIL_MCP_TEST_BROWSER=1 to include headless Playwright."""
import base64
import json
import os
import unittest
from html.parser import HTMLParser
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from exmcp import credential_ui as ui

PNG = base64.b64decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8A'
                       'AQUBAScY42YAAAAASUVORK5CYII=')


class Page(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.tags = []
        self.feed(html)
        self.close()

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))

    def attributes(self, tag):
        return [attrs for name, attrs in self.tags if name == tag]


class TestCredentialUI(unittest.TestCase):
    def test_bound_values_and_config_allowlist(self):
        text = '"<b>example</b>&$script'
        html = ui.form_html(token=text, reason=text, account_hint=text, username_hint=text,
                            config={'protocol': 'imap', 'host': text, 'smtp_enabled': True,
                                    'password': 'must-not-appear', 'extra': 'must-not-appear'})
        page = Page(html)
        self.assertNotIn('must-not-appear', html)
        self.assertNotIn('<b>', html)
        initial = json.loads(page.attributes('form')[0]['data-initial'])
        self.assertEqual(initial, {'protocol': 'imap', 'host': text, 'smtp_enabled': True})
        inputs = {a['name']: a for a in page.attributes('input')}
        self.assertEqual(inputs['username']['value'], text)
        self.assertEqual(inputs['username']['placeholder'], text)
        self.assertEqual(inputs['token']['value'], text)
        self.assertEqual(inputs['password']['type'], 'password')
        self.assertNotIn('value', inputs['password'])

    def test_self_contained_page_and_supported_protocols(self):
        html = ui.form_html(token='demo')
        page = Page(html)
        for _, attrs in page.tags:
            self.assertNotIn('href', attrs)
            if 'src' in attrs:
                self.assertTrue(attrs['src'].startswith('data:image/'))
        self.assertIn("form-action 'none'", html)
        self.assertIn("connect-src 'self'", html)
        self.assertEqual([a['value'] for a in page.attributes('input') if a['name'] == 'protocol'],
                         ['ews', 'imap', 'pop3', 'smtp'])
        self.assertEqual(page.attributes('small'), [{}])
        self.assertIn('<small>© SH-DaWushi</small>', html)

    def test_local_logo_precedence_and_fallback(self):
        with TemporaryDirectory() as directory, patch.object(ui, '_ASSETS', Path(directory)):
            self.assertEqual(ui._logo(), 'mail-mcp')
            svg = b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 50 40"/>'
            (ui._ASSETS / 'logo.svg').write_bytes(svg)
            self.assertIn('data:image/svg+xml;base64,' + base64.b64encode(svg).decode(), ui._logo())
            (ui._ASSETS / 'logo.png').write_bytes(PNG)
            self.assertIn('data:image/png;base64,', ui._logo())

    def test_frozen_overrides_only_images_with_size_limit(self):
        builtin = ui.form_html(token='test')
        with TemporaryDirectory() as directory, patch.object(ui.sys, 'frozen', True, create=True), \
                patch.object(ui.sys, 'executable', str(Path(directory) / 'mail-mcp.exe')):
            root = Path(directory)
            for suffix in ['html', 'css', 'js']:
                (root / f'form.{suffix}').write_text('not bundled', encoding='utf-8')
            self.assertEqual(ui.form_html(token='test'), builtin)
            svg = b'<svg xmlns="http://www.w3.org/2000/svg"><title>custom-logo</title></svg>'
            (root / 'logo.svg').write_bytes(svg)
            (root / 'logo.png').write_bytes(PNG)
            self.assertIn(base64.b64encode(PNG).decode(), ui._logo())
            (root / 'logo.png').write_bytes(PNG.ljust(1024 * 1024 + 1))
            html = ui.form_html(token='test')
            self.assertNotIn('custom-logo', html)
            self.assertNotIn('not bundled', html)
            self.assertEqual(Page(html).attributes('img')[0]['src'],
                             'data:image/svg+xml;base64,' + base64.b64encode(svg).decode())
            with patch.object(ui.sys, 'frozen', False):
                self.assertEqual(ui.form_html(token='test'), builtin)
            (root / 'logo.svg').write_bytes(svg.ljust(1024 * 1024 + 1))
            self.assertEqual(ui.form_html(token='test'), builtin)

    def test_managed_metadata_is_display_only(self):
        config = {'managed': True, 'email_domains': ['example.invalid'], 'protocol': 'imap',
                  'host': 'mail.example.invalid', 'port': 993, 'security': 'ssl', 'smtp_enabled': False}
        page = Page(ui.form_html(token='demo', config={**config, 'private_subjects': ['private']}))
        self.assertEqual(json.loads(page.attributes('form')[0]['data-initial']), config)
        self.assertFalse({'managed', 'email_domains'} & {a['name'] for a in page.attributes('input')})


if os.getenv('MAIL_MCP_TEST_BROWSER') == '1':
    class TestOfflineBrowser(unittest.TestCase):
        def test_managed_retry_and_interactive(self):
            from playwright.sync_api import sync_playwright

            with sync_playwright() as pw:
                browser = pw.chromium.launch(headless=True)
                context = browser.new_context(offline=True, service_workers='block')
                context.set_default_timeout(4000)
                errors = []
                context.route('**/*', lambda route: (errors.append(route.request.url), route.abort()))
                page = context.new_page()
                page.on('pageerror', lambda e: errors.append(str(e)))
                page.evaluate('''() => {
                    window.posts = [];
                    window.fetch = async (path, options) => {
                        posts.push([path, options.method, JSON.parse(options.body)]);
                        return {json: async () => ({ok: posts.length % 2 === 0, message:'retry'})};
                    };
                }''')
                cases = [
                    dict(protocol='ews', service_endpoint='https://mail.example.invalid/EWS/Exchange.asmx',
                         domain='EXAMPLE', auth_type='NTLM', version='Exchange2019',
                         default_timezone='Asia/Shanghai', smtp_enabled=False),
                    dict(protocol='imap', host='imap.example.invalid', port=993, security='ssl',
                         imap_sent='Sent', smtp_enabled=True, smtp_host='smtp.example.invalid',
                         smtp_port=587, smtp_security='starttls'),
                    dict(protocol='pop3', host='pop.example.invalid', port=995, security='ssl', smtp_enabled=False),
                    dict(protocol='smtp', host='smtp.example.invalid', port=587, security='starttls', smtp_enabled=False),
                ]
                for connection in cases:
                    cfg = dict(connection, managed=True, email_domains=['example.invalid'], email='old@example.invalid')
                    page.set_content(ui.form_html(token='test', config=cfg, reason='new policy'))
                    self.assertEqual(page.locator('#reason').inner_text(), 'new policy')
                    self.assertIn('@example.invalid', page.locator('#domains').inner_text())
                    summary = page.locator('#managed').inner_text()
                    self.assertIn('已由管理员配置', summary)
                    self.assertIn(connection['protocol'].upper(), summary)
                    for key, value in connection.items():
                        if key in ('security', 'smtp_security'):
                            self.assertIn('SSL/TLS' if value == 'ssl' else 'STARTTLS', summary)
                        elif key not in ('protocol', 'smtp_enabled'):
                            self.assertIn(str(value), summary)
                    for width in (320, 390, 768, 1280):
                        page.set_viewport_size({'width': width, 'height': 844})
                        self.assertTrue(page.evaluate('document.documentElement.scrollWidth <= innerWidth'))
                    page.locator('[name=email]').fill('demo@example.invalid')
                    page.locator('[name=username]').fill('demo')
                    for password in (' demo ', 'retry'):
                        editable = '#picker input:enabled, #settings input:enabled, #settings select:enabled'
                        self.assertEqual(page.locator(editable).count(), 0)
                        page.locator('#password').fill(password)
                        page.locator('#submit').click()
                        expected = dict(connection, token='test', username='demo', password=password,
                                        email='demo@example.invalid')
                        self.assertEqual(page.evaluate('posts.at(-1)'), ['/submit', 'POST', expected])
                        if password != 'retry':
                            self.assertEqual(page.locator('#password').input_value(), '')
                            self.assertEqual(page.locator('#error').inner_text(), 'retry')
                    self.assertTrue(page.locator('#success').is_visible())
                page.set_content(ui.form_html(token='test', config={'managed': False}))
                page.get_by_text('IMAP', exact=True).click()
                self.assertTrue(page.locator('[name=host]').is_editable())
                self.assertEqual(page.locator('[name=port]').input_value(), '993')
                self.assertFalse(page.locator('#managed').is_visible())
                self.assertFalse(errors)
                browser.close()
