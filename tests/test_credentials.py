"""Synthetic loopback requests only; never use a browser, mailbox or existing data."""
import json
import os
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from exmcp import client, credentials as auth, dpapi, paths, transport


FORM = dict(username="sample-login", password=" sample-code ", email="tester@example.test",
            protocol="imap", security="ssl", port=993, host="imap.example.test",
            smtp_enabled=True, smtp_host="smtp.example.test", smtp_port=587, smtp_security="starttls")


class Loopback:
    def __init__(self, url):
        parsed = urlsplit(url)
        assert parsed.hostname == "127.0.0.1" and parsed.port
        self.host = parsed.netloc
        self.path = "/?" + parsed.query
        self.token = parse_qs(parsed.query)["t"][0]

    def request(self, method, path, body=None, headers=None):
        conn = HTTPConnection(self.host, timeout=4)
        try:
            conn.request(method, path, body, headers or {})
            response = conn.getresponse()
            return response.status, response.read().decode("utf-8"), response.headers
        finally:
            conn.close()

    def post(self, headers=None, body=None, **changes):
        hdr = {"Origin": "http://" + self.host, "Content-Type": "application/json"}
        hdr.update(headers or {})
        if hdr["Origin"] is None:
            del hdr["Origin"]
        if body is None:
            body = json.dumps({**FORM, "token": self.token, **changes}).encode()
        code, raw, _ = self.request("POST", "/submit", body, hdr)
        return code, json.loads(raw)


class CredentialsTest(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.start(patch.dict(os.environ, MAIL_MCP_HOME=tmp.name, MAIL_MCP_NO_BROWSER="0"))
        self.browser = self.start(patch.object(auth.webbrowser, "open", return_value=False))
        self.verify = self.start(patch.object(transport, "verify", return_value=None))
        if os.name != "nt":
            # Only for non-Windows CI; Windows exercises CryptProtectData directly.
            import base64
            self.start(patch.object(dpapi, "encrypt", lambda b, _: base64.b64encode(b)))
            self.start(patch.object(dpapi, "decrypt", lambda b, _: base64.b64decode(b)))

    def start(self, patcher):
        self.addCleanup(patcher.stop)
        return patcher.start()

    def test_private_directory_and_legacy_record(self):
        with patch.dict(os.environ, MAIL_MCP_HOME="", APPDATA=str(self.root),
                        EXMCP_HOME=str(self.root / "old")):
            self.assertEqual(Path(paths.data_home()), self.root / "mail-mcp")
            self.assertFalse((self.root / "old").exists())
        old = {"username": "old-user", "password": "old-test", "domain": "TEST"}
        raw = dpapi.encrypt(json.dumps(old).encode(), b"exchange-mcp.credentials.v1")
        Path(auth.cred_path()).write_bytes(raw)
        cred = auth.load_credential()
        self.assertEqual(cred.profile, {})
        self.assertEqual(cred.as_ntlm_username(), "TEST\\old-user")
        self.assertEqual(auth.mark_failure(cred), 1)
        auth.mark_success(cred)
        self.assertEqual(auth.load_credential().fail_count, 0)
        new = auth.Credential("new-user", "new-test", profile={"protocol": "pop3"})
        auth.save_credential(new)
        auth.mark_failure(cred)
        auth.mark_success(cred)
        self.assertEqual(auth.load_credential(), new)
        self.assertTrue(auth.clear_credential())
        self.assertIsNone(auth.load_credential())

    def test_scope_and_invalid_requests(self):
        def browser(url, new):
            page = Loopback(url)
            self.assertEqual(page.request("GET", "/")[0], 403)
            self.assertEqual(page.request("GET", page.path, headers={"Host": "example.test"})[0], 403)
            code, body, hdr = page.request("GET", page.path)
            self.assertEqual(code, 200)
            self.assertIn(page.token, body)
            self.assertEqual(hdr["Cache-Control"], "no-store")
            self.assertEqual(hdr["Referrer-Policy"], "no-referrer")
            self.assertIn("frame-ancestors 'none'", hdr["Content-Security-Policy"])
            for hdr in [{"Host": "example.test"}, {"Origin": None}, {"Origin": "null"},
                        {"Origin": "http://example.test"}]:
                self.assertEqual(page.post(headers=hdr)[0], 403)
            self.assertEqual(page.post(token="错误")[0], 403)
            self.assertEqual(page.post(headers={"Content-Type": "text/plain"})[0], 415)
            for bad in (b"[]", b"{", b"X" * 16385):
                self.assertEqual(page.post(body=bad)[0], 400)
            for fields in ({"password": ""}, {"username": []}, {"username": "a\r\nb"}, {"port": 0}):
                self.assertEqual(page.post(**fields)[0], 400)
            self.verify.assert_not_called()
            self.assertIsNone(auth.load_credential())
            return False

        self.browser.side_effect = browser
        self.assertIsNone(auth.prompt_in_browser())

    def test_retry_then_save_once_and_redact(self):
        old = auth.Credential("previous", "previous-code", profile={"email": "previous@example.test"})
        auth.save_credential(old)
        before = Path(auth.cred_path()).read_bytes()
        marker = "server-text-never-log"
        self.verify.side_effect = [client.CredentialExpired(marker), client.ConnectionFailed(marker),
                                   RuntimeError(marker), None, None]

        def browser(url, new):
            page = Loopback(url)
            self.token = page.token
            html = page.request("GET", page.path)[1]
            self.assertIn(old.username, html)
            self.assertIn(old.profile["email"], html)
            self.assertNotIn(old.password, html)
            for expected in (401, 502, 502, 500):
                with patch.object(paths.os, "replace", side_effect=OSError(marker)):
                    code, payload = page.post()
                self.assertEqual(code, expected)
                self.assertFalse(payload["ok"])
                self.assertNotIn(marker, payload["message"])
                self.assertEqual(Path(auth.cred_path()).read_bytes(), before)
                self.assertEqual({p.name for p in self.root.iterdir()}, {auth.CRED_FILE, "audit.log"})
            self.assertEqual(page.post(), (200, {"ok": True}))
            self.assertEqual(page.post()[0], 410)
            self.assertEqual(page.request("GET", page.path)[0], 410)
            return True

        self.browser.side_effect = browser
        cred = auth.prompt_in_browser(reason=marker)
        self.assertEqual(self.verify.call_count, 5)
        self.assertEqual(cred, auth.load_credential())
        self.assertEqual(cred.profile, client.config_from_form(FORM).to_dict())
        self.assertEqual(client.load_config().to_dict(), cred.profile)
        self.assertEqual(cred.password, FORM["password"])
        self.assertEqual(cred.last_ok_at, cred.saved_at)
        public = repr(cred) + json.dumps(auth.prompt_result_dict(cred))
        public += json.dumps(auth.prompt_result_dict(None, self.token))
        public += (self.root / "audit.log").read_text(encoding="utf-8")
        for value in (marker, self.token, FORM["username"], FORM["password"], FORM["email"], FORM["host"]):
            self.assertNotIn(value, public)
            self.assertNotIn(value.encode(), Path(auth.cred_path()).read_bytes())

    def test_no_browser_or_simultaneous_prompt(self):
        with patch.dict(os.environ, MAIL_MCP_NO_BROWSER="1"):
            self.assertIsNone(auth.prompt_in_browser())
        self.assertIsNone(auth.prompt_in_browser(open_browser=False))
        self.browser.assert_not_called()

        def browser(url, new):
            self.assertIsNone(auth.prompt_in_browser())
            return False

        self.browser.side_effect = browser
        self.assertIsNone(auth.prompt_in_browser())
        self.browser.assert_called_once()

    def test_smtp_errors_are_distinct_and_static(self):
        self.verify.side_effect = [transport.SMTPRejected("hidden"), transport.SMTPFailed("hidden")]

        def browser(url, new):
            page = Loopback(url)
            for expected in (401, 502):
                status, payload = page.post()
                self.assertEqual(status, expected)
                self.assertIn("SMTP", payload["message"])
                self.assertNotIn("hidden", payload["message"])
                self.assertIsNone(auth.load_credential())
            return False

        self.browser.side_effect = browser
        self.assertIsNone(auth.prompt_in_browser())

    def test_concurrent_submit_and_expiration_during_verification(self):
        entered, resume = threading.Event(), threading.Event()

        def slow_verify(cfg, cred):
            entered.set()
            resume.wait(5)

        def browser(url, new):
            page = Loopback(url)
            with ThreadPoolExecutor(1) as pool:
                pending = pool.submit(page.post)
                try:
                    self.assertTrue(entered.wait(2))
                    self.assertEqual(page.post()[0], 409)
                    clock.return_value = 102
                finally:
                    resume.set()
                self.assertEqual(pending.result(timeout=3)[0], 410)
            return True

        self.browser.side_effect = browser
        self.verify.side_effect = slow_verify
        with patch.object(auth, "time", wraps=auth.time) as mock_time:
            clock = mock_time.monotonic
            clock.return_value = 100
            self.assertIsNone(auth.prompt_in_browser(timeout_s=1))
        self.verify.assert_called_once()
        self.assertIsNone(auth.load_credential())
