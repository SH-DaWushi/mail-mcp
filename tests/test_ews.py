"""Offline EWS checks: real library types, synthetic mailbox, no network or saved login."""

import json
import logging
import os
import tempfile
import unittest
from types import SimpleNamespace as NS
from unittest.mock import Mock, patch

from exchangelib import CalendarItem, Configuration, Message
from exchangelib.autodiscover.protocol import AutodiscoverProtocol
from exchangelib.errors import ErrorNameResolutionNoResults, UnauthorizedError
from exchangelib.ewsdatetime import EWSDate, EWSDateTime, UTC
from exchangelib.folders import FolderCollection
from exchangelib.properties import Attendee, Mailbox
from exchangelib.protocol import Protocol
from exchangelib.queryset import QuerySet
from exchangelib.transport import NOAUTH
from exchangelib.util import MNS, SOAPNS
from exchangelib.version import EXCHANGE_2016, Version

from exmcp import client, queries, readonly, redact


ENV = "MAIL_MCP_PRIVATE_SUBJECTS"
URL = "https://mail.example.invalid/EWS/Exchange.asmx"


def soap(operation):
    return (f'<s:Envelope xmlns:s="{SOAPNS}" xmlns:m="{MNS}">'
            f'<s:Body>{operation}</s:Body></s:Envelope>').encode()


def folder(*items):
    return NS(name="Inbox", all=lambda: NS(order_by=lambda *_: items),
              filter=lambda *_args, **_kwargs: NS(order_by=lambda *_: items),
              view=lambda **_: items)


class OfflineEWS(unittest.TestCase):
    def setUp(self):
        home = tempfile.TemporaryDirectory()
        self.addCleanup(home.cleanup)
        env = patch.dict(os.environ, MAIL_MCP_HOME=home.name, EXMCP_HOME=home.name)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop(ENV, None)
        for target in ("socket.getaddrinfo", "socket.socket.connect"):
            guard = patch(target, side_effect=AssertionError("offline test"))
            guard.start()
            self.addCleanup(guard.stop)

    def test_fixed_rules_are_additive_and_admin_terms_are_literal(self):
        for raw in (None, "[]", '["Project X", "a.*b"]'):
            if raw is not None:
                os.environ[ENV] = raw
            for subject in ("Re: [ 密 ]", "【密】", "【 密 】", "[密]"):
                self.assertTrue(redact.is_confidential(subject))
            for subject in (None, "", "[密集]", "【密码】", "axxb"):
                self.assertFalse(redact.is_confidential(subject))
        self.assertTrue(redact.is_confidential("Re: PROJECT x update"))
        self.assertTrue(redact.is_confidential("a.*b"))

    def test_invalid_rules_do_not_echo_configuration_or_release_text(self):
        for raw in ("", "BAD_VALUE", '"BAD_VALUE"', "null", "{}", '["BAD_VALUE",1]', '[" "]', '[""]'):
            os.environ[ENV] = raw
            for subject in (None, "[密]", "other"):
                with self.assertRaises(redact.PrivateSubjectConfigError) as cm:
                    queries.event_brief(NS(subject=subject, text_body="BODY"))
                self.assertNotIn("BAD_VALUE", str(cm.exception))
                self.assertIsNone(cm.exception.__context__)

    def test_sensitive_fields_and_attachment_content_never_accessed(self):
        class Private:
            subject = "draft alpha"
            name = "attachment.txt"

            @property
            def text_body(self):
                raise AssertionError("private body read")

            @property
            def content(self):
                raise AssertionError("attachment read")

        os.environ[ENV] = '["Alpha"]'
        item = Private()
        item.attachments = [Private()]
        account = NS(fetch=lambda **_: iter([item]), inbox=folder(item), sent=folder())
        result = queries.get_message(account, "test-id")
        self.assertIsNone(result["body"])
        self.assertTrue(result["body_withheld"])
        self.assertTrue(result["attachments"][0]["content_withheld"])
        self.assertNotIn("content", result["attachments"][0])
        for brief in (result, queries.list_inbox(account)["items"][0],
                      queries.search_mail(account)["items"][0], queries.event_brief(item)):
            self.assertTrue(brief["is_confidential"])
            self.assertIsNone(brief["preview"])

    def test_regular_body_truncation_and_scrubbing(self):
        msg = Message(subject="hello", text_body="preview text")
        result = queries.get_message(NS(fetch=lambda **_: iter([msg])), "test-id", body_len=7)
        self.assertEqual(result["body"], "preview")
        self.assertFalse(result["is_confidential"])
        self.assertIsNone(result["body_withheld"])
        values = ["138-1234-5678", "https://example.invalid/?mkey%5B%5D=abc", "[cid:x]"]
        self.assertEqual(redact.scrub(values), ["138xxxx5678", "https://example.invalid/?mkey%5B%5D=***", ""])

    def test_all_day_and_recurring_events_and_aggregations(self):
        person = Mailbox(name="Example", email_address="user@example.invalid")
        event = CalendarItem(subject="[密] event", is_all_day=True, is_recurring=True,
                             start=EWSDate(2025, 3, 4), end=EWSDate(2025, 3, 4),
                             required_attendees=[Attendee(mailbox=person)], text_body="PRIVATE")
        stamp = EWSDateTime(2025, 3, 3, 9, tzinfo=UTC)
        msg = Message(subject="draft alpha", text_body="PRIVATE", datetime_received=stamp)
        os.environ[ENV] = '["Alpha"]'
        account = NS(protocol=Mock(), inbox=folder(msg), sent=folder(msg), calendar=folder(event))
        brief = queries.list_calendar(account)["items"][0]
        self.assertEqual(brief["start"], "2025-03-04")
        self.assertEqual(brief["required_attendees"][0]["email"], person.email_address)
        self.assertTrue(brief["is_recurring"])
        with patch("exchangelib.services.ResolveNames") as resolve:
            resolve.return_value.call.return_value = iter([person])
            related = queries.person_timeline(account, "Example", mail_limit=1)
        digest = queries.timespan_digest(account, mail_limit=1)
        for result in (digest, related):
            self.assertEqual((result["mail_count"], result["event_count"]), (1, 1))
            self.assertTrue(result["truncated"] and result["mail_truncated"])
            self.assertFalse(result["calendar_truncated"])
            self.assertNotIn("PRIVATE", json.dumps(result))
            self.assertTrue(all(x["is_confidential"] and x["preview"] is None for x in result["timeline"]))
        self.assertEqual(digest["per_day"]["2025-03-04"]["event"], 1)

    def test_exchangelib_paging_and_calendar_view(self):
        collection = FolderCollection(account=None, folders=[])
        seen = []

        def fake_query(qs):
            seen.append((qs.offset, qs.max_items, qs.calendar_view))
            if qs.calendar_view:
                qs.calendar_view.to_xml(version=Version(EXCHANGE_2016))
                return [CalendarItem(subject=str(d), start=EWSDate(2025, 1, d)) for d in (1, 2)]
            return [Message(subject="item")]

        with patch.object(QuerySet, "_query", fake_query):
            self.assertEqual(len(queries._page(collection.all(), 4, 3)), 1)
            self.assertEqual(seen[0], (3, 4, None))
            result = queries.list_calendar(NS(calendar=collection), offset=1, limit=1)
            self.assertEqual(seen[1][:2], (0, 3))
            self.assertEqual(result["items"][0]["subject"], "2")
            self.assertFalse(result["truncated"])

    def test_large_calendar_windows_explicitly_report_scan_limit(self):
        cap = queries.CALENDAR_SCAN_LIMIT
        event = NS(start=EWSDate(2025, 1, 1), subject="meeting")
        view = Mock(return_value=[event] * (cap + 1))
        account = NS(protocol=Mock(), calendar=NS(view=view), inbox=folder(), sent=folder())
        page = queries.list_calendar(account, limit=100_000, offset=cap - 1)
        self.assertEqual(page["count"], 1)
        self.assertEqual(view.call_args.kwargs["max_items"], cap + 1)
        with self.assertRaises(client.ExchangeError):
            queries.list_calendar(account, offset=cap)
        digest = queries.timespan_digest(account, event_limit=100_000)
        self.assertEqual(digest["event_count"], cap)
        with patch("exchangelib.services.ResolveNames") as resolve:
            resolve.return_value.call.return_value = []
            related = queries.person_timeline(account, "absent")
        self.assertEqual(related["event_count"], 0)
        for result in (page, digest, related):
            self.assertTrue(result["truncated"] and result["calendar_truncated"])
            self.assertEqual(result["calendar_scan_limit"], cap)
        view.return_value = [event] * cap
        self.assertFalse(queries.list_calendar(account, limit=cap)["truncated"])

    def test_failed_read_is_not_an_empty_or_partial_result(self):
        error = UnauthorizedError("private provider details")
        account = NS(protocol=Mock(), fetch=lambda **_: iter([error]), inbox=folder(),
                     sent=folder(error), calendar=folder(error), root=NS(walk=lambda: iter([error])))
        with patch("exchangelib.services.ResolveNames") as resolve:
            resolve.return_value.call.return_value = [ErrorNameResolutionNoResults("no results")]
            for call in (lambda: queries.get_message(account, "x"), lambda: queries.list_folders(account),
                         lambda: queries.timespan_digest(account), lambda: queries.list_calendar(account),
                         lambda: queries.person_timeline(account, "Example")):
                with self.assertRaises(UnauthorizedError):
                    call()
            account.sent = folder()
            account.calendar.view = Mock(side_effect=error)
            with self.assertRaises(UnauthorizedError):
                queries.timespan_digest(account)
            resolve.return_value.call.side_effect = error
            with patch("exmcp.paths.audit") as audit, self.assertRaises(UnauthorizedError):
                queries.person_timeline(account, "Example", event_limit=0)
            audit.assert_called_once_with("resolve_names_failed")
        public_error = client.classify_connect_error(error)
        self.assertIsInstance(public_error, client.CredentialExpired)
        self.assertNotIn("private provider details", str(public_error))

    def test_only_declared_read_actions_are_allowed(self):
        self.assertIsNone(readonly.classify("POST", URL, soap("<m:FindItem/>")))
        for op in readonly.KNOWN_WRITE_OPERATIONS:
            self.assertIsNotNone(readonly.classify("POST", URL, soap(f"<m:{op}/>")))
        for xml in (None, b"invalid", soap(""), soap("<m:FindItem/><m:GetItem/>"), soap("<m:Unknown/>")):
            self.assertIsNotNone(readonly.classify("POST", URL, xml))
        for verb in readonly.FORBIDDEN_METHODS:
            self.assertNotIn("private", readonly.classify(verb, URL + "?private", None))

    def test_real_ews_and_discovery_sessions_without_sending(self):
        readonly.install()
        self.assertTrue(readonly.is_installed())
        self.assertFalse(logging.getLogger("exchangelib.util").isEnabledFor(logging.ERROR))
        for cls in (Protocol, AutodiscoverProtocol):
            protocol = cls(config=Configuration(service_endpoint=URL, version=Version(EXCHANGE_2016), auth_type=NOAUTH))
            data = protocol.dummy_xml()
            self.assertIsNone(readonly.classify("POST", URL, data))
            for make_session in (lambda: protocol.raw_session(URL), protocol.create_session):
                with patch("requests.Session.send") as send, make_session() as session:
                    session.trust_env = False
                    session.post(URL, data=data)
                    send.assert_called_once()
                    with patch("exmcp.paths.audit") as audit, self.assertRaises(readonly.ReadOnlyViolation):
                        session.post(URL + "?private", data=soap("<m:UnknownPrivate/>"))
                    audit.assert_called_once_with("readonly_blocked")
                    send.assert_called_once()
