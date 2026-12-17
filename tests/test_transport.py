"""Isolated protocol tests: fake servers only, no credential store or live connections."""

import imaplib
import os
import poplib
import smtplib
import ssl
import tempfile
import traceback
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, patch

from exchangelib.errors import UnauthorizedError

from exmcp import client, credentials, readonly, transport


EMAIL = "tester@example.com"
SECRET = "fake-not-a-password"
ENDPOINT = "https://mail.example.com/EWS/Exchange.asmx"


def config(protocol, **values):
    return client.config_from_form(dict(email=EMAIL, protocol=protocol,
                                       host="mail.example.com", **values))


def login(cfg):
    return credentials.Credential("tester", SECRET, profile=cfg.to_dict())


class TransportTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.mock(patch.dict(os.environ, MAIL_MCP_HOME=temp.name))
        self.network = self.mock(patch("socket.getaddrinfo", side_effect=AssertionError("network")))
        self.addCleanup(self.network.assert_not_called)

    def mock(self, patcher):
        result = patcher.start()
        self.addCleanup(patcher.stop)
        return result

    def test_fields_and_default_ports(self):
        for name, implicit, upgrade in (("imap", 993, 143), ("pop3", 995, 110), ("smtp", 465, 587)):
            cfg = config(name.upper(), username="ignored", password=SECRET)
            self.assertEqual((cfg.protocol, cfg.port, cfg.security), (name, implicit, "ssl"))
            self.assertFalse({"username", "password"} & cfg.to_dict().keys())
            self.assertEqual(config(name, security="STARTTLS").port, upgrade)
        cfg = config("imap", port="999", smtp_enabled="on", smtp_host="smtp.example.com",
                     smtp_security="starttls", imap_sent="已发送")
        self.assertEqual((cfg.port, cfg.smtp_port, cfg.imap_sent), (999, 587, "已发送"))
        self.assertEqual(client.config_from_form({"email": EMAIL}), client.Config(email=EMAIL))

    def test_invalid_forms_never_echo_input(self):
        valid = dict(email=EMAIL, protocol="imap", host="mail.example.com")
        for changes in (
            {"protocol": SECRET}, {"email": "a@localhost"}, {"email": "a@@example.com"},
            {"email": "a b@example.com"}, {"email": "a@b..com"}, {"email": ""},
            {"email": "a@domain.com\n"}, {"host": "imap://example.com"}, {"host": "a:993"},
            {"port": True}, {"port": -1}, {"port": 65536}, {"port": "1.2"}, {"port": 0},
            {"security": "plain"}, {"smtp_enabled": True}, {"smtp_enabled": "invalid"},
            {"smtp_enabled": True, "smtp_host": "example.com", "smtp_security": "off"},
            {"imap_sent": "Sent\r\n"}, {"protocol": "ews", "version": SECRET},
            {"protocol": "ews", "auth_type": SECRET}, {"protocol": "ews", "domain": [SECRET]},
        ):
            with self.subTest(changes=changes), self.assertRaises(client.FormError) as error:
                client.config_from_form({**valid, **changes, "password": SECRET})
            self.assertNotIn(SECRET, str(error.exception))

    def test_endpoint_requires_https_and_no_inline_credentials(self):
        for url in ("http://example.com", "https://", "https://example.com:70000",
                    "https://[", "https://foo\\bar", "https://example.com?x=y",
                    f"https://u:{SECRET}@example.com/", "https://example.com/#fragment"):
            with self.assertRaises(client.FormError) as error:
                client.validate_endpoint(url)
            self.assertNotIn(SECRET, str(error.exception))
        client.validate_endpoint(ENDPOINT)

    def test_load_priority_and_legacy(self):
        (self.home / client.CONFIG_FILE).write_text('{"mailbox":"old@example.com"}', encoding="utf8")
        cfg = config("imap")
        with patch.object(credentials, "load_credential", return_value=login(cfg)) as load:
            self.assertEqual(client.load_config(), cfg)
            self.assertEqual(client.load_config(None).email, "old@example.com")
            self.assertEqual(client.load_config(credentials.Credential("test", SECRET)).protocol, "ews")
            load.assert_called_once_with()

    def test_profile_mismatch_fails_before_auth(self):
        for cfg in (config("ews", service_endpoint=ENDPOINT), config("imap")):
            other = replace(cfg, host="other.example.net", service_endpoint="https://other.example.net")
            with self.assertRaises(client.ConnectionFailed):
                transport.verify(other, login(cfg))
            with patch.object(credentials, "load_credential", return_value=login(cfg)) as load:
                with self.assertRaises(client.ConnectionFailed):
                    client.connect(other)
                load.assert_called_once_with()

    def test_ews_forces_read_and_does_not_persist(self):
        cfg = config("ews", service_endpoint=ENDPOINT, version="Exchange2016", default_timezone="UTC")
        with patch("exchangelib.Account") as factory, patch.object(credentials, "load_credential") as load:
            query = factory.return_value.inbox.all.return_value
            page = query.only.return_value.__getitem__
            page.return_value = []
            self.assertIsNone(transport.verify(cfg, login(cfg)))
            query.only.assert_called_once_with("id")
            page.assert_called_once_with(slice(None, 1))
            self.assertFalse(factory.call_args.kwargs["autodiscover"])
            self.assertEqual(factory.call_args.kwargs["config"].service_endpoint, ENDPOINT)
            load.assert_not_called()
            self.assertFalse(list(self.home.iterdir()))
            page.return_value = [UnauthorizedError(SECRET)]
            with self.assertRaises(client.CredentialExpired) as error:
                transport.verify(cfg, login(cfg))
            self.assertNotIn(SECRET, str(error.exception))
            self.assertFalse(list(self.home.iterdir()))

    def test_ews_legacy_no_arg_connect_verifies_same_snapshot(self):
        old = credentials.Credential("tester", SECRET, saved_at=10)
        client.save_config(config("ews", service_endpoint=ENDPOINT, default_timezone="UTC"))
        with patch("exchangelib.Account") as factory, patch.object(credentials, "load_credential", return_value=old), \
                patch.object(credentials, "mark_success") as success:
            self.assertIs(client.connect(), factory.return_value)
            success.assert_called_once_with(old)
            self.assertFalse((self.home / client.AD_CACHE_FILE).exists())

    def test_ews_discovery_rejects_untrusted_endpoints(self):
        cfg = config("ews", default_timezone="UTC")
        with patch("exchangelib.autodiscover.protocol.AutodiscoverProtocol") as discover, \
                patch("exchangelib.Account") as account:
            result = discover.return_value.get_user_settings.return_value
            result.redirect_address = result.redirect_url = None
            for url in ("http://mail.example.com/", "https://example.com.attacker.test/",
                        "https://notexample.com/"):
                result.ews_url = url
                with self.assertRaises(client.ConnectionFailed):
                    transport.verify(cfg, login(cfg))
            account.assert_not_called()
            result.ews_url = ENDPOINT
            transport.verify(cfg, login(cfg))
            account.assert_called_once()
            self.assertFalse(list(self.home.iterdir()))

    def test_nested_ews_error_classification(self):
        for exc, kind in ((UnauthorizedError(SECRET), client.CredentialExpired),
                          (readonly.ReadOnlyViolation(SECRET), client.ReadOnlyGuardTripped),
                          (OSError(SECRET), client.ConnectionFailed)):
            wrapped = RuntimeError(SECRET)
            wrapped.__cause__ = exc
            error = client.classify_connect_error(wrapped)
            self.assertIsInstance(error, kind)
            self.assertNotIn(SECRET, str(error))

    def test_tls_modes_and_read_only_operations(self):
        for protocol, constructor, upgrade, operations in (
            ("imap", "imaplib.IMAP4", "starttls", ["login", "select", "logout"]),
            ("pop3", "poplib.POP3", "stls", ["user", "pass_", "stat", "close"]),
            ("smtp", "smtplib.SMTP", "starttls", ["ehlo_or_helo_if_needed", "auth", "quit", "close"]),
        ):
            for mode in ("ssl", "starttls"):
                with self.subTest(protocol=protocol, mode=mode), \
                        patch(constructor + ("_SSL" if mode == "ssl" else "")) as factory:
                    cfg = config(protocol, security=mode)
                    conn = factory.return_value
                    conn.starttls.return_value = (220 if protocol == "smtp" else "OK", [])
                    conn.stls.return_value = b"+OK ready"
                    conn.login.return_value = conn.select.return_value = ("OK", [])
                    conn.esmtp_features = {"auth": "PLAIN LOGIN"}
                    conn.auth.return_value = (235, b"ok")
                    transport.verify(cfg, login(cfg))
                    self.assertGreater(factory.call_args.kwargs["timeout"], 0)
                    args = factory.call_args if mode == "ssl" else getattr(conn, upgrade).call_args
                    ctx = args.kwargs["ssl_context" if protocol == "imap" else "context"]
                    self.assertTrue(ctx.check_hostname)
                    self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
                    self.assertEqual([call[0] for call in conn.method_calls],
                                     ([] if mode == "ssl" else [upgrade]) + operations)
                    if protocol == "imap":
                        conn.select.assert_called_once_with("INBOX", readonly=True)

    def test_insecure_upgrade_never_attempts_login(self):
        for protocol, constructor, upgrade in (("imap", "imaplib.IMAP4", "starttls"),
                                               ("pop3", "poplib.POP3", "stls"),
                                               ("smtp", "smtplib.SMTP", "starttls")):
            with self.subTest(protocol=protocol), patch(constructor) as factory:
                cfg = config(protocol, security="starttls")
                conn = factory.return_value
                getattr(conn, upgrade).side_effect = ssl.SSLCertVerificationError(SECRET)
                with self.assertRaises(client.ConnectionFailed) as error:
                    transport.verify(cfg, login(cfg))
                self.assertNotIn(SECRET, str(error.exception))
                for name in ("login", "auth", "user", "pass_"):
                    getattr(conn, name).assert_not_called()

    def test_auth_vs_connection_errors_and_redaction(self):
        for constructor, protocol, method, exc, kind in (
            ("imaplib.IMAP4_SSL", "imap", "login", imaplib.IMAP4.error(SECRET), client.CredentialExpired),
            ("imaplib.IMAP4_SSL", "imap", "login", imaplib.IMAP4.abort(SECRET), client.ConnectionFailed),
            ("poplib.POP3_SSL", "pop3", "pass_", poplib.error_proto(SECRET), client.CredentialExpired),
            ("poplib.POP3_SSL", "pop3", "stat", poplib.error_proto(SECRET), client.ConnectionFailed),
            ("poplib.POP3_SSL", "pop3", "stat", TimeoutError(SECRET), client.ConnectionFailed),
        ):
            with self.subTest(method=method), patch(constructor) as factory:
                cfg = config(protocol)
                getattr(factory.return_value, method).side_effect = exc
                try:
                    transport.verify(cfg, login(cfg))
                except kind:
                    self.assertNotIn(SECRET, traceback.format_exc())
                else:
                    self.fail("expected a classified error")

    def test_secondary_smtp_rejection_is_not_retried(self):
        cfg = config("pop3", smtp_enabled=True, smtp_host="smtp.example.com")
        with patch("poplib.POP3_SSL") as reader, patch("smtplib.SMTP_SSL") as smtp:
            server = smtp.return_value
            server.esmtp_features = {"auth": "PLAIN LOGIN CRAM-MD5"}
            for code, kind in ((535, transport.SMTPRejected), (454, transport.SMTPFailed)):
                server.reset_mock()
                server.auth.side_effect = smtplib.SMTPAuthenticationError(code, SECRET.encode())
                with self.assertRaises(kind) as error:
                    transport.verify(cfg, login(cfg))
                self.assertNotIn(SECRET, str(error.exception))
                self.assertEqual(smtp.call_args.args, (cfg.smtp_host, 465))
                server.auth.assert_called_once()
                server.sendmail.assert_not_called()
                server.close.assert_called_once()
            reader.return_value.stat.assert_called()

    def test_post_login_query_errors_and_no_folder_fallback(self):
        cfg = config("imap")
        with patch("imaplib.IMAP4_SSL") as factory:
            factory.return_value.login.return_value = ("OK", [])
            for reason, kind in (("[AUTHENTICATIONFAILED]", client.CredentialExpired),
                                 ("[NOPERM]", client.ConnectionFailed)):
                with self.assertRaises(kind):
                    with transport.session(cfg, login(cfg)) as conn:
                        self.assertIs(conn, factory.return_value)
                        raise imaplib.IMAP4.error(reason)
        account = Mock()
        account.root.walk.return_value = []
        with self.assertRaises(client.ExchangeError):
            client.resolve_folder(account, "unknown", "inbox")
