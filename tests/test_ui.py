"""Offline checks; no browser, mail server or Windows profile required."""
import base64
import json
import unittest
from html.parser import HTMLParser
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from exmcp import credential_ui as ui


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
        self.assertRegex(html, r'<small>© [^<]+</small>')

    def test_local_logo_precedence_and_fallback(self):
        with TemporaryDirectory() as directory, patch.object(ui, '_ASSETS', Path(directory)):
            self.assertEqual(ui._logo(), 'mail-mcp')
            svg = b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 50 40"/>'
            (ui._ASSETS / 'logo.svg').write_bytes(svg)
            self.assertIn('data:image/svg+xml;base64,' + base64.b64encode(svg).decode(), ui._logo())
            (ui._ASSETS / 'logo.png').write_bytes(b'png fixture')
            self.assertIn('data:image/png;base64,', ui._logo())
