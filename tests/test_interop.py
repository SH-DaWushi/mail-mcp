"""Exercise real stdlib mail clients against isolated loopback TLS peers."""

import os
import tempfile
import unittest
from email.header import Header
from unittest.mock import patch

from exmcp import mail_queries, transport
from exmcp.client import config_from_form
from exmcp.credentials import Credential
from local_tls import HOST, POP, contexts, peer


class LoopbackInterop(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        env = patch.dict(os.environ, MAIL_MCP_HOME=tmp.name)
        env.start()
        self.addCleanup(env.stop)
        self.server_tls, self.client_tls = contexts(tmp.name)

    def exercise(self, protocol, security, *, private=False):
        with peer(protocol, security, self.server_tls) as (port, commands), \
                patch('ssl.create_default_context', return_value=self.client_tls), \
                patch('socket.getfqdn', return_value='localhost.test'):
            cfg = config_from_form(dict(protocol=protocol, host=HOST, port=port,
                                        security=security, email='reader@example.test'))
            cred = Credential(cfg.email, 'synthetic-only', profile=cfg.to_dict())
            transport.verify(cfg, cred)
            if protocol != 'smtp':
                inbox = mail_queries.dispatch('list_inbox', cfg, cred, limit=1)
                item, = inbox['items']
                message = mail_queries.dispatch('get_message', cfg, cred, item['id'])
                if private:
                    self.assertTrue(item['is_confidential'])
                    self.assertIsNone(item['preview'])
                    self.assertIsNone(message['body'])
                else:
                    self.assertEqual(item['subject'], 'Local fixture')
                    self.assertIn('Local test body', message['body'])
        return commands

    def test_imap_examine_and_peek(self):
        for mode in ('ssl', 'starttls'):
            with self.subTest(mode=mode):
                commands = self.exercise('imap', mode)
                self.assertEqual(commands.count('EXAMINE'), 3)
                self.assertEqual(commands.count('LOGIN'), 3)
                self.assertEqual(commands.count('LOGOUT'), 3)
                self.assertEqual(commands.count('STARTTLS'), 3 if mode == 'starttls' else 0)

    def test_pop3_no_delete_or_quit(self):
        for mode in ('ssl', 'starttls'):
            with self.subTest(mode=mode):
                commands = self.exercise('pop3', mode)
                self.assertEqual(commands.count('PASS'), 3)
                self.assertEqual(commands.count('STLS'), 3 if mode == 'starttls' else 0)
                self.assertIn('STAT', commands)
                self.assertIn('TOP', commands)
                self.assertIn('RETR', commands)

    def test_pop3_private_message_stops_after_headers(self):
        subject = Header('[密] Local fixture', 'utf-8').encode().encode('ascii')
        with patch.dict(POP, TOP=POP['TOP'].replace(b'Local fixture', subject)):
            commands = self.exercise('pop3', 'ssl', private=True)
        self.assertIn('TOP', commands)
        self.assertNotIn('RETR', commands)

    def test_smtp_auth_only(self):
        for mode in ('ssl', 'starttls'):
            with self.subTest(mode=mode):
                prefix = ['EHLO', 'STARTTLS'] if mode == 'starttls' else []
                self.assertEqual(self.exercise('smtp', mode), prefix + ['EHLO', 'AUTH', 'QUIT'])
