"""Offline MCP surface tests: synthetic snapshots, mocked I/O, isolated home."""
from contextlib import redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from exchangelib.errors import UnauthorizedError

import server
from exmcp import client, credentials, mail_queries, queries, readonly, redact, transport


def snapshot(protocol="imap", **options):
    profile = client.Config(email="private-login@example.com", protocol=protocol,
                            host="host.example.com", **options)
    return credentials.Credential(profile.email, "synthetic-secret", saved_at=10,
                                  profile=profile.to_dict())


class MailServerTests(unittest.TestCase):
    def setUp(self):
        home = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, MAIL_MCP_HOME=home, MAIL_MCP_NO_BROWSER="0",
                                     MAIL_MCP_AUTO_SETUP="1"))
        self.enterContext(patch.object(server, "_auto_prompted", False))
        self.cred = snapshot()
        self.load = self.enterContext(patch.object(credentials, "load_credential", return_value=self.cred))
        self.prompt = self.enterContext(patch.object(credentials, "prompt_in_browser", return_value=None))
        self.save = self.enterContext(patch.object(credentials, "save_credential"))
        self.success = self.enterContext(patch.object(credentials, "mark_success"))
        self.failure = self.enterContext(patch.object(credentials, "mark_failure"))
        self.verify = self.enterContext(patch.object(transport, "verify"))
        self.ews_verify = self.enterContext(patch.object(transport, "verify_ews"))
        self.connect = self.enterContext(patch.object(client, "connect"))
        self.session = self.enterContext(patch.object(transport, "session", side_effect=AssertionError))

    def assert_private(self, result):
        text = json.dumps(result)
        for term in (self.cred.password, self.cred.username, "host.example.com", "raw-message"):
            self.assertNotIn(term, text)

    def test_daily_digest_contract_and_redaction(self):
        day = "2026-03-01"
        data = {"timeline": [{"subject": "13812345678", "kind": "mail"}], "truncated": True}
        with patch.object(mail_queries, "dispatch", return_value=data) as dispatch:
            out = server.timespan_digest(since=day, until=day, mail_limit=100_000, event_limit=100_000)
        self.assertTrue(out["ok"] and out["truncated"])
        self.assertEqual(out["timeline"][0]["subject"], "138xxxx5678")
        dispatch.assert_called_once_with("timespan_digest", client.load_config(self.cred), self.cred,
                                         day, day, 7, 100_000, 100_000)
        self.load.assert_called_once_with()
        self.success.assert_called_once_with(self.cred)
        self.verify.assert_not_called()
        self.connect.assert_not_called()

    def test_tool_routes(self):
        for name, params, expected in [
            ("list_inbox", {}, (50, 0, False)), ("list_sent", {}, (50, 0)), ("list_folders", {}, ()),
            ("list_folder", {"folder_name": "Inbox"}, ("Inbox", 50, 0)),
            ("search_mail", {"keyword": "brief"}, ("brief", None, None, None, None, None, 50, 0, False)),
            ("list_calendar", {}, (None, None, 7, 50, 0)),
            ("get_message", {"message_id": "item"}, ("item", 4000)),
            ("person_timeline", {"person": "test"}, ("test", None, None, 30, 30, 30)),
            ("timespan_digest", {}, (None, None, 7, 50, 50)),
        ]:
            with self.subTest(tool=name), patch.object(mail_queries, "dispatch", return_value={}) as dispatch:
                self.load.return_value = snapshot("pop3")
                self.assertTrue(getattr(server, name)(**params)["ok"])
                self.assertEqual(dispatch.call_args.args[0], name)
                self.assertEqual(dispatch.call_args.args[3:], expected)
                self.assertIs(dispatch.call_args.args[2], self.load.return_value)
            with self.subTest(ews=name), patch.object(queries, name, return_value={}) as ews:
                self.load.return_value = snapshot("ews")
                self.assertTrue(getattr(server, name)(**params)["ok"])
                ews.assert_called_once_with(self.connect.return_value, *expected)
                self.assertIs(self.connect.call_args.args[1], self.load.return_value)

    def test_smtp_verification_only(self):
        self.load.return_value = snapshot("smtp")
        result = server.verify_connection()
        self.assertTrue(result["connected"] and result["smtp_verified"])
        self.assert_private(result)
        self.verify.assert_called_once()
        self.assertEqual(server.list_inbox()["status"], "unsupported")
        self.assertEqual(server.timespan_digest()["status"], "unsupported")
        self.session.assert_not_called()
        self.connect.assert_not_called()
        self.success.assert_called_once()

    def test_ews_verify_does_not_login_twice(self):
        self.load.return_value = snapshot("ews", smtp_enabled=True)
        self.ews_verify.return_value = SimpleNamespace(inbox=SimpleNamespace(name="Inbox"),
                                                      calendar=SimpleNamespace(name="Calendar"))
        result = server.verify_connection()
        self.assertEqual(result["inbox"], "Inbox")
        self.assertEqual(result["calendar"], "Calendar")
        self.assertTrue(result["smtp_verified"])
        self.assert_private(result)
        self.ews_verify.assert_called_once()
        self.verify.assert_not_called()
        self.connect.assert_not_called()

    def test_first_use_reuses_verified_form_result(self):
        self.load.return_value = None
        self.prompt.return_value = self.cred
        self.assertFalse(server.credential_status()["credential_saved"])
        self.assertTrue(server.verify_connection()["need_credential"])
        self.prompt.assert_not_called()
        with patch.object(mail_queries, "dispatch", return_value={"count": 0}) as dispatch:
            self.assertTrue(server.list_inbox(limit=1)["ok"])
        self.assertIs(dispatch.call_args.args[2], self.cred)
        self.prompt.assert_called_once()
        self.save.assert_not_called()
        self.verify.assert_not_called()

    def test_auto_cancel_latches_until_explicit_setup(self):
        self.load.return_value = None
        self.assertTrue(server.list_inbox()["need_credential"])
        self.assertTrue(server.list_folders()["need_credential"])
        self.prompt.assert_called_once()
        self.prompt.return_value = self.cred
        result = server.setup_credential(reason="raw-message")
        self.assertTrue(result["ok"] and result["credential_saved"])
        self.assertEqual(result["status"], "saved")
        self.assertNotIn("raw-message", str(self.prompt.call_args))
        self.assert_private(result)
        self.save.assert_not_called()
        self.verify.assert_not_called()

    def test_no_browser_and_automatic_switches(self):
        self.load.return_value = None
        os.environ["MAIL_MCP_AUTO_SETUP"] = "0"
        self.assertTrue(server.list_inbox()["need_credential"])
        self.prompt.assert_not_called()
        self.assertEqual(server.setup_credential()["status"], "cancelled")
        self.prompt.assert_called_once()
        os.environ["MAIL_MCP_NO_BROWSER"] = "1"
        self.assertEqual(server.setup_credential()["status"], "cancelled")
        self.prompt.assert_called_once()

    def test_rejected_credential_does_not_loop(self):
        new = snapshot("pop3")
        self.prompt.return_value = new
        with patch.object(mail_queries, "dispatch", side_effect=client.CredentialExpired("raw-message")) as read:
            result = server.list_inbox()
        self.assertTrue(result["need_credential"])
        self.assert_private(result)
        self.assertEqual([c.args[2] for c in read.call_args_list], [self.cred, new])
        self.assertEqual(self.failure.call_count, 2)
        new.fail_count = 1
        self.load.return_value = new
        self.assertTrue(server.list_inbox()["need_credential"])
        self.prompt.assert_called_once()
        self.success.assert_not_called()

    def test_stale_probe_never_retries_old_password(self):
        self.cred.fail_count = 1
        self.assertTrue(server.credential_status()["likely_invalid"])
        self.assertTrue(server.verify_connection()["need_credential"])
        self.verify.assert_not_called()
        self.prompt.assert_not_called()
        self.assertTrue(server.list_inbox()["need_credential"])
        self.prompt.assert_called_once()
        self.failure.assert_not_called()

    def test_transport_failure_is_not_login_failure(self):
        self.verify.side_effect = client.ConnectionFailed("raw-message")
        out = server.verify_connection()
        self.assertEqual(out["kind"], "connection")
        self.assert_private(out)
        self.failure.assert_not_called()
        self.prompt.assert_not_called()

    def test_late_ews_rejection(self):
        self.load.return_value = snapshot("ews")
        with patch.object(queries, "list_sent", side_effect=UnauthorizedError("raw-message")):
            result = server.list_sent()
        self.assertTrue(result["need_credential"])
        self.assert_private(result)
        self.prompt.assert_called_once()
        self.failure.assert_called_once_with(self.load.return_value)

    def test_static_errors(self):
        for error in (client.CredentialExpired, client.CredentialMissing, client.ConnectionFailed,
                      client.ConfigMissing, client.ReadOnlyGuardTripped, readonly.ReadOnlyViolation,
                      client.ExchangeError, client.FormError, redact.PrivateSubjectConfigError, ValueError):
            with self.subTest(error=error):
                self.load.side_effect = error("raw-message")
                out = server.credential_status()
                self.assertFalse(out["ok"])
                self.assert_private(out)

    def test_endpoint_change_fails_closed_including_unreadable_store(self):
        for cred in (self.cred, credentials.Credential("legacy", "test"), None):
            self.load.return_value = cred
            if cred is None:
                Path(credentials.cred_path()).write_bytes(b"not a credential")
            with patch.object(client, "save_config") as save:
                out = server.configure(service_endpoint="https://other.example.com/EWS/Exchange.asmx")
                self.assertEqual(out["kind"], "configuration_locked")
                save.assert_not_called()
                self.assert_private(server.configure())

    def test_legacy_clear_and_reconfigure_during_read(self):
        self.load.side_effect = [credentials.Credential("legacy", "test"), None]
        self.assertTrue(server.verify_connection()["need_credential"])
        self.ews_verify.assert_not_called()

    def test_prefill_only_valid_ews_settings(self):
        self.load.return_value = None
        self.assertFalse(server.configure(service_endpoint="http://host.example.com")["ok"])
        self.assertFalse(Path(client.config_path()).exists())
        out = server.configure(email=self.cred.username, service_endpoint="https://host.example.com/EWS/Exchange.asmx")
        self.assertTrue(out["ok"])
        self.assert_private(out)
        self.assertEqual(client.load_config(None).email, self.cred.username)
        self.prompt.assert_not_called()

    def test_invalid_limits_do_not_connect_or_prompt(self):
        for out in [server.search_mail(limit=-1), server.list_inbox(offset=-1),
                    server.get_message("id", -1), server.timespan_digest(mail_limit=100_001)]:
            self.assertEqual(out["kind"], "argument")
        self.load.assert_not_called()
        self.prompt.assert_not_called()

    def test_cli_offline_and_setup(self):
        output = StringIO()
        with redirect_stdout(output):
            self.assertEqual(server.main(["--selftest"]), 0)
        self.assertTrue(json.loads(output.getvalue())["all_passed"])
        self.load.assert_not_called()
        self.prompt.assert_not_called()
        self.prompt.return_value = self.cred
        output = StringIO()
        with redirect_stdout(output):
            self.assertEqual(server.main(["--setup"]), 0)
        out = json.loads(output.getvalue())
        self.assertTrue(out["credential_saved"])
        self.assert_private(out)
