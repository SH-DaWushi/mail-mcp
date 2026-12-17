"""本地内存邮件与只读协议替身；不读取真实配置，不创建网络连接。"""

import inspect
import json
import os
import poplib
import tempfile
import unittest
from contextlib import nullcontext
from email import policy
from email.message import EmailMessage
from unittest.mock import patch

from exmcp import mail_queries as q, queries, redact
from exmcp.client import Config, ExchangeError


def mail(subject='Example', body='Body', date='Mon, 02 Mar 2026 08:00:00 +0800', *, rich=False):
    msg = EmailMessage(policy=policy.SMTP)
    msg['Subject'] = subject
    msg['From'] = '示例 <demo@example.invalid>'
    msg['To'] = 'list@example.invalid'
    msg['Cc'] = '审阅 <review@example.invalid>'
    if date:
        msg['Date'] = date
    msg.set_content(body)
    if rich:
        msg.add_alternative('<p>html fallback</p>', subtype='html')
        msg.add_attachment('not the body', filename='附件.txt')
        inner = EmailMessage()
        inner.set_content('nested text')
        msg.add_attachment(inner)
    return msg.as_bytes()


class IMAP:
    def __init__(self):
        self.boxes = {'INBOX': {}, 'Sent Mail': {}}
        self.validity = b'1234567890'
        self.body_requests = []
        self.searches = []
        self.flags = {}

    def list(self):
        return 'OK', [b'(\\Noselect) "/" "Main"', b'() "/" INBOX'] + [
            b'(\\Sent) "/" "Sent Mail"' for name in self.boxes if name == 'Sent Mail']

    def select(self, name, readonly=False):
        assert readonly and name.startswith('"') and name.endswith('"')
        self.folder = q._decode_mailbox(name.encode())
        return ('OK' if self.folder in self.boxes else 'NO'), []

    def response(self, name):
        assert name == 'UIDVALIDITY'
        return name, [self.validity]

    def uid(self, command, first, *args):
        box = self.boxes[self.folder]
        if command == 'SEARCH':
            assert first is None
            self.searches.append(args)
            return 'OK', [b' '.join(str(n).encode() for n in box)]
        assert command == 'FETCH'
        rows = []
        for n in map(int, first.split(',')):
            if n not in box:
                continue
            internal, raw = box[n]
            if args[0] == '(UID BODY.PEEK[])':
                self.body_requests.append((self.folder, n))
                rows.extend([(b'1 (BODY[] {123}', raw), f' UID {n})'.encode()])
            else:
                assert args[0] == '(UID FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[HEADER])'
                meta = (f'1 (UID {n} FLAGS ({self.flags.get(n, "")}) INTERNALDATE "{internal}" '
                        f'RFC822.SIZE {len(raw)} BODY[HEADER] {{123}}').encode()
                rows.extend([(meta, raw.partition(b'\r\n\r\n')[0] + b'\r\n\r\n'), b')'])
        return 'OK', rows


class POP3:
    def __init__(self, *messages):
        self.rows = list(enumerate(messages, 100))
        self.body_requests = []

    def uidl(self):
        return b'+OK', [f'{i} stable-{uid}'.encode() for i, (uid, _) in enumerate(self.rows, 1)], 0

    def stat(self):
        return len(self.rows), 0

    def list(self):
        return b'+OK', [f'{i} {len(msg)}'.encode() for i, (_, msg) in enumerate(self.rows, 1)], 0

    def top(self, i, lines):
        assert lines == 0
        return b'+OK', self.rows[i - 1][1].partition(b'\r\n\r\n')[0].split(b'\r\n'), 0

    def retr(self, i):
        self.body_requests.append(i)
        return b'+OK', self.rows[i - 1][1].splitlines(), 0


class Queries(unittest.TestCase):
    def setUp(self):
        home = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, MAIL_MCP_HOME=home, MAIL_MCP_PRIVATE_SUBJECTS='[]'))
        self.cfg = Config(protocol='imap', default_timezone='Asia/Shanghai')
        self.conn = IMAP()
        self.session = self.enterContext(patch.object(q.transport, 'session',
                                         side_effect=lambda *_: nullcontext(self.conn)))

    def pop(self, *messages):
        self.cfg.protocol = 'pop3'
        self.conn = POP3(*messages)

    def run_query(self, name, *args, **kwargs):
        result = q.dispatch(name, self.cfg, None, *args, **kwargs)
        return json.loads(json.dumps(redact.scrub(result)))

    def test_signatures_dispatch_and_unsupported(self):
        for name, fn in q._QUERIES.items():
            params = list(inspect.signature(fn).parameters.values())
            self.assertEqual([p.name for p in params[:2]], ['cfg', 'cred'])
            self.assertEqual(params[2:], list(inspect.signature(getattr(queries, name)).parameters.values())[1:])
        with self.assertRaises(ExchangeError):
            self.run_query('_select')
        self.cfg.protocol = 'smtp'
        self.assertFalse(self.run_query('list_inbox')['ok'])
        self.pop()
        for name in ('list_calendar', 'list_sent'):
            self.assertEqual(self.run_query(name)['status'], 'unsupported')
        self.assertFalse(self.run_query('list_inbox', unread_only=True)['ok'])
        self.session.assert_not_called()

    def test_digest_combines_inbox_sent_local_day_and_offset(self):
        self.conn.boxes['INBOX'] = {
            8: ('01-Mar-2026 15:59:59 +0000', mail('before')),
            9: ('01-Mar-2026 16:00:00 +0000', mail('first')),
            10: ('02-Mar-2026 16:00:00 +0000', mail('after')),
        }
        self.conn.boxes['Sent Mail'] = {9: ('02-Mar-2026 15:59:59 +0000', mail('last'))}
        self.cfg.max_items = 1
        result = self.run_query('timespan_digest', '2026-03-02', '2026-03-02', mail_limit=100000)
        self.assertEqual([i['subject'] for i in result['timeline']], ['last', 'first'])
        self.assertEqual([i['direction'] for i in result['timeline']], ['out', 'in'])
        self.assertEqual(result['per_day'], {'2026-03-02': {'mail': 2, 'event': 0}})
        self.assertFalse(result['truncated'])
        self.assertFalse(result['capabilities']['calendar'])
        self.assertIn('SINCE', self.conn.searches[0])
        self.assertIn('BEFORE', self.conn.searches[0])
        result = self.run_query('search_mail', since='2026-03-01T16:00:00Z', until='2026-03-02T00:00:00+08:00')
        self.assertEqual([i['subject'] for i in result['items']], ['first'])
        self.assertEqual(self.run_query('list_sent')['items'][0]['subject'], 'last')

    def test_uidvalidity_folder_and_immutable_ids(self):
        name = '示例 & "示例"'
        self.conn.boxes[name] = {1234567890: (' 2-Mar-2026 12:00:00 -0200', mail('标题', rich=True))}
        self.assertEqual(self.run_query('list_folders')['count'], 2)
        msg_id = self.run_query('list_folder', name)['items'][0]['id']
        detail = self.run_query('get_message', msg_id, body_len=2)
        self.assertEqual(detail['body'], 'Bo')
        self.assertTrue(detail['body_truncated'])
        self.assertEqual(len(detail['attachments']), 2)
        self.assertEqual(detail['attachments'][0]['name'], '附件.txt')
        self.assertTrue(all(a['content_withheld'] for a in detail['attachments']))
        self.assertNotIn('not the body', str(detail))
        self.assertNotIn('nested text', str(detail))
        self.conn.validity = b'2'
        with self.assertRaises(ExchangeError):
            self.run_query('get_message', msg_id)
        with self.assertRaises(ExchangeError):
            self.run_query('get_message', msg_id + 'abc')
        with self.assertRaises(ExchangeError):
            self.run_query('list_folder', 'folder\r\ninvalid')

    def test_confidential_no_body_request(self):
        os.environ['MAIL_MCP_PRIVATE_SUBJECTS'] = '["restricted"]'
        self.conn.boxes['INBOX'] = {
            1: ('02-Mar-2026 08:00:00 +0800', mail('[ 密 ] 内容', 'filtered')),
            2: ('02-Mar-2026 09:00:00 +0800', mail('RESTRICTED', 'filtered')),
        }
        result = self.run_query('list_inbox')
        for item in result['items']:
            self.assertIsNone(item['preview'])
            detail = self.run_query('get_message', item['id'])
            self.assertTrue(detail['is_confidential'])
            self.assertIsNone(detail['body'])
        self.assertEqual(self.run_query('search_mail', keyword='filtered')['count'], 0)
        self.assertEqual(self.conn.body_requests, [])
        os.environ['MAIL_MCP_PRIVATE_SUBJECTS'] = 'bad'
        with self.assertRaises(redact.PrivateSubjectConfigError):
            self.run_query('list_inbox')

    def test_pagination_unread_search_person_and_missing_sent(self):
        self.conn.boxes['INBOX'] = {
            1: ('02-Mar-2026 09:00:00 +0800', mail('a', 'find me')),
            2: ('02-Mar-2026 08:00:00 +0800', mail('b')),
            3: ('02-Mar-2026 10:00:00 +0800', mail('c')),
        }
        self.conn.flags[3] = '\\Seen'
        result = self.run_query('list_inbox', 1, 1)
        self.assertTrue(result['has_more'])
        self.assertEqual(result['items'][0]['subject'], 'a')
        self.assertEqual(self.conn.body_requests, [('INBOX', 1)])
        result = self.run_query('list_inbox', unread_only=True)
        self.assertEqual(result['count'], 2)
        self.assertIn('UNSEEN', self.conn.searches[-1])
        result = self.run_query('search_mail', keyword='FIND', sender='示例', recipient='review@')
        self.assertEqual(result['count'], 1)
        self.assertEqual(self.run_query('search_mail', sender='review@')['count'], 0)
        result = self.run_query('person_timeline', '审阅', '2026-03-02', '2026-03-02', mail_limit=2)
        self.assertEqual(result['mail_count'], 2)
        self.assertTrue(result['truncated'])
        del self.conn.boxes['Sent Mail']
        self.assertFalse(self.run_query('list_sent')['ok'])
        result = self.run_query('timespan_digest', '2026-03-02', '2026-03-02')
        self.assertTrue(result['truncated'])
        self.assertFalse(result['capabilities']['sent'])

    def test_pop_uidl_renumbering_confidential_and_no_calendar(self):
        self.pop(mail('【密】', 'filtered'), mail('public', 'visible'))
        result = self.run_query('timespan_digest', '2026-03-02', '2026-03-02')
        self.assertFalse(result['truncated'])
        self.assertFalse(result['capabilities']['sent'])
        self.assertEqual(self.conn.body_requests, [2])
        items = {m['subject']: m for m in result['timeline']}
        self.assertIsNone(items['【密】']['preview'])
        self.conn.rows.pop(0)
        self.assertEqual(self.run_query('get_message', items['public']['id'])['body'].strip(), 'visible')
        self.assertEqual(self.conn.body_requests, [2, 1])
        with self.assertRaises(ExchangeError):
            self.run_query('get_message', items['【密】']['id'])
        self.assertEqual(self.run_query('list_folders')['folders'][0]['total_count'], 1)

    def test_pop_limited_coverage_and_no_top_fallback(self):
        self.pop(mail(), mail(date=None))
        with patch.object(q, '_MAX_POP', 1):
            result = self.run_query('timespan_digest', '2026-03-02', '2026-03-02')
            self.assertTrue(result['truncated'])
            self.assertEqual(len(result['warnings']), 2)
        with patch.object(q, '_MAX_MESSAGE', 1):
            self.assertTrue(self.run_query('search_mail', keyword='body')['truncated'])
        with patch.object(self.conn, 'top', side_effect=poplib.error_proto('-ERR')):
            with self.assertRaises(ExchangeError):
                self.run_query('list_inbox')
        self.assertEqual(self.conn.body_requests, [])

    def test_bounded_folder_pages_do_not_hide_older_messages(self):
        self.conn.boxes['INBOX'] = {n: ('02-Mar-2026 08:00:00 +0800', mail(str(n))) for n in range(1, 5)}
        with patch.object(q, '_MAX_IMAP', 2):
            page = self.run_query('list_inbox', limit=1, offset=2)
            self.assertEqual(page['order_by'], 'uid_desc')
            self.assertTrue(page['has_more'])
            self.assertEqual(page['items'][0]['subject'], '2')
            result = self.run_query('timespan_digest', '2026-03-02', '2026-03-02')
            self.assertTrue(result['truncated'])
            self.assertFalse(result['has_more'])
        self.pop(mail('1'), mail('2'), mail('3'))
        with patch.object(q, '_MAX_POP', 2):
            page = self.run_query('list_inbox', offset=2)
            self.assertEqual(page['order_by'], 'sequence_desc')
            self.assertFalse(page['has_more'])
            self.assertEqual(page['items'][0]['subject'], '1')

    def test_invalid_or_missing_ids_do_not_fall_back_to_sequence_numbers(self):
        self.conn.validity = None
        with self.assertRaises(ExchangeError):
            self.run_query('list_inbox')
        self.pop(mail())
        with patch.object(self.conn, 'uidl', side_effect=poplib.error_proto('-ERR')):
            with self.assertRaises(ExchangeError):
                self.run_query('list_inbox')
        with patch.object(self.conn, 'uidl', side_effect=poplib.error_proto('-ERR [AUTH]')):
            with self.assertRaises(poplib.error_proto):
                self.run_query('list_inbox')

    def test_html_legacy_charset_and_headerless_plain_text(self):
        html = EmailMessage(policy=policy.SMTP)
        html.set_content('<head>hidden</head><p>示例 &amp; 演示</p><script>hidden</script>',
                         subtype='html', charset='gb18030')
        self.pop(html.as_bytes(), b'\r\nplain\r\n')
        texts = [m['preview'].strip() for m in self.run_query('list_inbox')['items']]
        self.assertCountEqual(texts, ['示例 & 演示', 'plain'])

    def test_limits_and_invalid_range(self):
        for values in ((0, 0), (1, -1)):
            with self.assertRaises(ExchangeError):
                self.run_query('list_inbox', *values)
        with self.assertRaises(ExchangeError):
            self.run_query('timespan_digest', '2026-03-03', '2026-03-02')
        self.session.assert_not_called()
