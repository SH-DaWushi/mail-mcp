"""Deployment policy: isolated files, synthetic profiles, no access to saved logins."""

from contextlib import chdir
from dataclasses import replace
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from exmcp import client, credentials, deployment, redact, transport


EMAIL = "reader@Example.test"
IMAP = dict(protocol="imap", host="in.example.test", port=993, security="ssl")
SMTP = dict(smtp_enabled=True, smtp_host="out.example.test", smtp_port=587, smtp_security="starttls")
EWS = dict(protocol="ews", service_endpoint="https://mail.example.test/EWS/Exchange.asmx",
           domain="ORG", auth_type="NTLM", version="Exchange2016", default_timezone="UTC")
MANAGED = dict(mode="managed", connection=IMAP, email_domains=["Example.test"])


class DeploymentTests(unittest.TestCase):
    def setUp(self):
        base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.source = base / "source" / "mail-mcp.json"
        self.file = base / "program" / "mail-mcp.json"
        self.source.parent.mkdir()
        self.file.parent.mkdir()
        self.enterContext(patch.object(deployment, "__file__", str(self.source.parent / "exmcp/deployment.py")))
        self.enterContext(patch.object(sys, "frozen", True, create=True))
        self.enterContext(patch.object(sys, "executable", str(self.file.with_suffix(".exe"))))
        self.enterContext(patch.dict(os.environ, MAIL_MCP_HOME=str(base)))
        os.environ.pop("MAIL_MCP_PRIVATE_SUBJECTS", None)
        for name in ("socket.getaddrinfo", "socket.socket.connect", "exmcp.credentials.load_credential"):
            blocked = self.enterContext(patch(name, side_effect=AssertionError("unexpected I/O")))
            self.addCleanup(blocked.assert_not_called)

    def write(self, value):
        self.file.write_text(json.dumps(value), encoding="utf-8")

    def test_fixed_location_required_in_binary_and_optional_in_source(self):
        self.source.write_text(json.dumps(MANAGED), encoding="utf-8-sig")
        with chdir(self.source.parent), patch.dict(os.environ, MAIL_MCP_CONFIG=str(self.source)), \
                patch.object(sys, "argv", ["mail-mcp", "--config", str(self.source)]), \
                patch.object(sys, "_MEIPASS", str(self.source.parent), create=True):
            with self.assertRaises(deployment.DeploymentError):
                deployment.load()
            self.write({"mode": "interactive"})
            self.assertFalse(deployment.load().managed)
        with patch.object(sys, "frozen", False), chdir(self.file.parent):
            self.assertTrue(deployment.load().managed)
            self.source.write_bytes(b"not json")
            with self.assertRaises(deployment.DeploymentError):
                deployment.load()
            with patch.object(deployment, "__file__", str(self.file.parent / "missing/exmcp/deployment.py")):
                self.assertEqual(deployment.load(), deployment.Deployment("interactive", {}, (), ()))

    def test_byte_limit_duplicates_encoding_and_invalid_json(self):
        limit = b'{"mode":"interactive"}'.ljust(65536)
        self.file.write_bytes(limit)
        self.assertFalse(deployment.load().managed)
        for raw in (limit + b" ", b"", b"\xff", b"[" * 2000, b"[]", b"null", b"{}",
                    b'{"mode":"interactive","mode":"managed"}',
                    b'{"mode":"interactive","connection":{"protocol":"ews","protocol":"imap"}}',
                    b'{"mode":"interactive","private_subjects":[NaN]}'):
            with self.subTest(size=len(raw)), self.assertRaises(deployment.DeploymentError):
                self.file.write_bytes(raw)
                deployment.load()

    def test_cached_policy_is_immutable_and_rechecks_content(self):
        self.write(MANAGED)
        original = deployment.load()
        with self.assertRaises(TypeError):
            original.connection["host"] = "changed.example.test"
        self.assertIs(deployment.load(), original)
        timestamp = self.file.stat().st_mtime_ns
        self.write({**MANAGED, "connection": {**IMAP, "host": "xx.example.test"}})
        os.utime(self.file, ns=(timestamp, timestamp))
        self.assertEqual(deployment.load().connection["host"], "xx.example.test")
        self.file.write_bytes(b"invalid")
        with self.assertRaises(deployment.DeploymentError):
            deployment.load()

    def test_closed_schema_without_echoing_input(self):
        for changes in (
            {"mode": True}, {"mode": "Managed"}, {"command": "SENTINEL"}, {"plugins": []},
            {"read_only": False}, {"verify_tls": False}, {"email_domains": []},
            {"email_domains": "example.test"}, {"email_domains": [None]}, {"email_domains": ["*.test"]},
            {"email_domains": ["192.0.2.1"]}, {"email_domains": ["a..test"]},
            {"private_subjects": False}, {"private_subjects": [" "]}, {"private_subjects": ["a\n"]},
            {"private_subjects": [{"pattern": "SENTINEL"}]}, {"connection": []}, {"connection": {}},
        ):
            with self.subTest(changes=changes), self.assertRaises(deployment.DeploymentError) as exc:
                self.write({**MANAGED, **changes})
                deployment.load()
            self.assertNotIn("SENTINEL", str(exc.exception))

    def test_connection_types_protocol_keys_and_complete_managed_endpoint(self):
        invalid = [
            {**IMAP, key: value} for key, value in (
                ("email", EMAIL), ("password", "SENTINEL"), ("token", "SENTINEL"), ("username", "SENTINEL"),
                ("domain", "ORG"), ("host", "https://SENTINEL"), ("port", "993"), ("port", True),
                ("port", 993.0), ("port", 0), ("port", 65536), ("security", "plain"), ("smtp_enabled", 0),
                ("smtp_enabled", "false"), ("smtp_host", "out.example.test"), ("protocol", "other"),
            )
        ]
        invalid += [
            {**IMAP, **SMTP, "smtp_port": "587"}, {**IMAP, **SMTP, "smtp_security": "off"},
            {**IMAP, "protocol": "smtp", "smtp_enabled": False}, {**IMAP, "smtp_enabled": True},
            {**EWS, "service_endpoint": "http://example.test"}, {**EWS, "auth_type": "other"},
            {**EWS, "service_endpoint": "https://user:SENTINEL@example.test"},
        ]
        for conn in invalid:
            for mode in ("interactive", "managed"):
                with self.subTest(conn=conn, mode=mode), self.assertRaises(deployment.DeploymentError) as exc:
                    self.write({**MANAGED, "connection": conn, "mode": mode})
                    deployment.load()
                self.assertNotIn("SENTINEL", str(exc.exception))
        for key in ("host", "port", "security", "smtp_host", "smtp_port", "smtp_security"):
            conn = {**IMAP, **SMTP}
            del conn[key]
            self.write({**MANAGED, "connection": conn})
            with self.subTest(missing=key), self.assertRaises(deployment.DeploymentError):
                deployment.load()
        for conn in ({"protocol": "ews"}, {**EWS, "service_endpoint": ""}):
            self.write({**MANAGED, "connection": conn})
            with self.assertRaises(deployment.DeploymentError):
                deployment.load()

    def test_interactive_hints_never_overwrite_saved_settings(self):
        self.write({**MANAGED, "mode": "interactive", "connection": {"protocol": "imap"}})
        hints = deployment.form_config(client.Config().to_dict())
        self.assertEqual(hints, dict(protocol="imap", email="", managed=False, email_domains=["example.test"]))
        saved = client.config_from_form(dict(email=EMAIL, **EWS))
        self.assertFalse(deployment.check(saved).managed)
        self.assertEqual(deployment.form_config(saved.to_dict())["service_endpoint"], EWS["service_endpoint"])
        for email in ("reader@sub.example.test", "reader@example.test.invalid", "reader@other.test"):
            with self.subTest(email=email), self.assertRaises(deployment.DeploymentError):
                deployment.check(replace(saved, email=email))

    def test_managed_form_round_trip_and_summary(self):
        for conn in (EWS, {**IMAP, **SMTP, "imap_sent": "Sent"},
                     {**IMAP, "protocol": "pop3", "port": 995}, {**IMAP, "protocol": "smtp", "port": 465}):
            with self.subTest(protocol=conn["protocol"]):
                self.write({**MANAGED, "connection": conn, "private_subjects": ["SENTINEL"]})
                ui = deployment.form_config(dict(email=EMAIL, password="hidden", host="old.example.test"))
                self.assertTrue(ui["managed"])
                self.assertNotIn("password", ui)
                self.assertNotIn("SENTINEL", str(ui))
                self.assertNotIn("old.example.test", str(ui))
                cfg = client.config_from_form(ui)
                self.assertTrue(deployment.check(cfg).managed)
                self.assertEqual(deployment.summary(), dict(mode="managed", protocol=conn["protocol"],
                                                           email_domain_count=1, private_subject_count=1))

    def test_locked_route_and_smtp_and_ews_settings(self):
        for conn, edits in (
            ({**IMAP, **SMTP}, dict(protocol="pop3", host="other.example.test", port=10993, security="starttls",
                                   smtp_host="other.example.test", smtp_port=465, smtp_security="ssl",
                                   smtp_enabled=False, email="reader@other.test", imap_sent="Custom")),
            (EWS, dict(service_endpoint="", domain="NEW", version="", auth_type="basic", default_timezone="")),
        ):
            self.write({**MANAGED, "connection": conn})
            cfg = client.config_from_form(dict(email=EMAIL, **conn))
            for key, value in edits.items():
                changed = client.config_from_form({**cfg.to_dict(), key: value})
                with self.subTest(field=key), self.assertRaises(deployment.DeploymentError):
                    deployment.check(changed)
        self.write({"mode": "interactive"})
        for broken in (replace(cfg, smtp_enabled=0), replace(cfg, email="invalid"), replace(cfg, port=False)):
            with self.assertRaises(deployment.DeploymentError):
                deployment.check(broken)

    def test_recheck_before_connect_never_retargets_old_profile(self):
        self.write(MANAGED)
        cfg = client.config_from_form(dict(email=EMAIL, **IMAP))
        saved = credentials.Credential("reader", "synthetic", profile=cfg.to_dict())
        client.check_binding(cfg, saved)
        new = replace(cfg, host="new.example.test")
        self.write({**MANAGED, "connection": {**IMAP, "host": new.host}})
        with self.assertRaises(deployment.DeploymentError):
            transport.verify(cfg, saved)
        with self.assertRaises(client.ConnectionFailed):
            transport.verify(new, saved)
        self.assertEqual(saved.profile, cfg.to_dict())
        self.write({**MANAGED, "connection": EWS})
        cfg = client.config_from_form(dict(email=EMAIL, **EWS))
        legacy = credentials.Credential("reader", "synthetic", saved_at=10)
        with self.assertRaises(client.ConnectionFailed):
            client.check_binding(cfg, legacy)
        with self.assertRaises(client.ConnectionFailed):
            client.check_binding(cfg, replace(legacy, domain="OTHER", profile=cfg.to_dict()))
        self.write({"mode": "interactive"})
        with self.assertRaises(client.ConnectionFailed):
            client.check_binding(cfg, legacy)

    def test_subjects_only_add_and_invalid_policy_fails_closed(self):
        self.write({"mode": "interactive", "private_subjects": ["File.Rule"]})
        os.environ["MAIL_MCP_PRIVATE_SUBJECTS"] = '["Env Rule"]'
        for text in ("[ 密 ]", "【密】", "re: FILE.rule", "fwd: env RULE"):
            self.assertTrue(redact.is_confidential(text))
        self.assertFalse(redact.is_confidential("FileXRule"))
        os.environ["MAIL_MCP_PRIVATE_SUBJECTS"] = "[]"
        self.assertTrue(redact.is_confidential("File.Rule"))
        self.write({"mode": "interactive", "private_subjects": None})
        with self.assertRaises(deployment.DeploymentError):
            redact.is_confidential("File.Rule")
