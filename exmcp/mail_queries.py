"""IMAP/POP3 只读查询。先筛邮件头，密件不请求正文，普通邮件限量取 MIME。"""

from __future__ import annotations

import base64
import hashlib
import poplib
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
from typing import Any
from zoneinfo import ZoneInfo

from . import redact, transport
from .client import ExchangeError, local_zone
from .queries import PREVIEW_LEN

_MAX_ITEMS = 500
_MAX_IMAP = 1000
_MAX_POP = 200
_MAX_HEADER = 128 * 1024
_MAX_MESSAGE = 2 * 1024 * 1024
_MAX_TOTAL = 16 * 1024 * 1024
_MAX_BODY = 32000
_MONTHS = 'Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split()
_INBOX = {'inbox', '收件箱'}
_SENT = ('sent', 'sent items', 'sent mail', 'sent messages', '已发送邮件', '已发送', '发件箱')
_STALE = '邮件 ID 无效或已过期，请重新列出邮件。'


def capabilities(cfg: Any) -> dict[str, Any]:
    imap = cfg.protocol == 'imap'
    return {
        'inbox': imap or cfg.protocol == 'pop3', 'sent': imap, 'folders': imap,
        'unread': imap, 'calendar': False, 'directory': False,
        'date_source': 'INTERNALDATE' if imap else ('Date' if cfg.protocol == 'pop3' else None),
    }


def _unsupported(cfg, reason):
    return {'ok': False, 'status': 'unsupported', 'protocol': cfg.protocol,
            'message': reason, 'capabilities': capabilities(cfg)}


def _limit(cfg, n, offset=0, *, digest=False):
    if n < 1 or offset < 0:
        raise ExchangeError('limit 必须为正数，offset 不能为负。')
    maximum = _MAX_ITEMS if digest else (getattr(cfg, 'max_items', None) or _MAX_ITEMS)
    return min(n, _MAX_ITEMS, max(1, maximum))


def _zone(cfg):
    try:
        name = getattr(cfg, 'default_timezone', '')
        return ZoneInfo(name) if name else local_zone()
    except (KeyError, ValueError) as e:
        raise ExchangeError('请检查 default_timezone 时区配置。') from e


def _bounds(cfg, since, until, days=None):
    zone = _zone(cfg)

    def parse(raw, end=False):
        if not raw:
            return None
        raw = raw.strip().replace('/', '-')
        dt = datetime.fromisoformat(raw.replace('Z', '+00:00'))
        if end and re.fullmatch(r'\d{4}-\d\d-\d\d', raw):
            dt = dt.replace(hour=23, minute=59, second=59, microsecond=999999)
        return dt.astimezone(zone) if dt.tzinfo else dt.replace(tzinfo=zone)

    try:
        start, end = parse(since), parse(until, True)
        if days is not None:
            end = end or datetime.now(zone)
            start = start or end - timedelta(days=days)
        if start and end and start > end:
            raise ValueError
        return start, end
    except (ValueError, OverflowError) as e:
        raise ExchangeError('请检查日期范围，使用 YYYY-MM-DD 或 ISO 时间。') from e


def _iso(dt):
    return dt.isoformat(timespec='seconds') if dt else None


def _maildate(value, zone):
    if value:
        try:
            dt = parsedate_to_datetime(str(value))
            if dt.tzinfo is not None:
                return dt.astimezone(zone)
        except (ValueError, TypeError, OverflowError, IndexError):
            pass
    return None


def _mailbox(name):
    """IMAP4rev1 修改版 UTF-7，始终作为单个 quoted-string 发送。"""
    if not name or len(name) > 1024 or re.search(r'[\x00-\x1f\x7f]', name):
        raise ExchangeError('无效的 IMAP 文件夹名。')

    def encode(m):
        data = base64.b64encode(m[0].encode('utf-16-be'), altchars=b'+,')
        return '&' + data.decode('ascii').rstrip('=') + '-'

    wire = re.sub(r'[^ -~]+', encode, name.replace('&', '&-'))
    return '"' + wire.replace('\\', '\\\\').replace('"', '\\"') + '"'


def _decode_mailbox(wire):
    def decode(m):
        if not m[1]:
            return '&'
        data = base64.b64decode(m[1] + '=' * (-len(m[1]) % 4), altchars=b'+,', validate=True)
        return data.decode('utf-16-be')

    if wire.startswith(b'"') and wire.endswith(b'"'):
        wire = re.sub(rb'\\(["\\])', rb'\1', wire[1:-1])
    return re.sub(r'&([A-Za-z0-9+,]*)-', decode, wire.decode('utf-8'))


def _folders(conn):
    status, rows = conn.list()
    if status != 'OK':
        raise ExchangeError('无法列出 IMAP 文件夹。')
    result = {}
    for row in rows:
        head, literal = row if isinstance(row, tuple) else (row, None)
        if not head:
            continue
        match = re.fullmatch(rb'\(([^)]*)\)\s+(?:NIL|"(?:[^"\\]|\\.)*")\s+(.+)', head, re.I)
        if not match:
            raise ExchangeError('无法解析 IMAP 文件夹列表。')
        flags = match[1].lower().split()
        if b'\\noselect' not in flags and b'\\nonexistent' not in flags:
            result[_decode_mailbox(literal or match[2])] = b'\\sent' in flags
    return result


def _sent(cfg, conn):
    custom = getattr(cfg, 'imap_sent', '')
    if custom:
        return custom
    folders = _folders(conn)
    for name, sent in folders.items():
        if sent:
            return name
    names = {name.casefold(): name for name in folders}
    return next((names[key] for key in _SENT if key in names), None)


def _select(conn, folder):
    status, _ = conn.select(_mailbox(folder), readonly=True)
    if status != 'OK':
        raise ExchangeError('无法只读打开指定 IMAP 文件夹。')
    _, values = conn.response('UIDVALIDITY')
    if not values or not values[0] or not re.fullmatch(rb'[1-9]\d{0,9}', values[0]):
        raise ExchangeError('服务器未提供 UIDVALIDITY，无法安全定位邮件。')
    return values[0].decode('ascii')


def _imap_search(conn, start, end, unread):
    # SEARCH 只比较服务端内部日期，不含时分秒及时区。先取 UTC 两侧一日，再精确过滤。
    criteria = ['UNSEEN'] if unread else []
    for key, value, shift in (('SINCE', start, -1), ('BEFORE', end, 2)):
        if value:
            d = value.astimezone(timezone.utc) + timedelta(days=shift)
            criteria.extend((key, f'{d.day:02}-{_MONTHS[d.month - 1]}-{d.year:04}'))
    status, data = conn.uid('SEARCH', None, *(criteria or ['ALL']))
    if status != 'OK' or not data or not isinstance(data[0], bytes):
        raise ExchangeError('IMAP 搜索失败。')
    ids = data[0].split()
    if any(not re.fullmatch(rb'[1-9]\d{0,9}', uid) for uid in ids):
        raise ExchangeError('服务器返回了无效 UID。')
    return sorted((int(uid) for uid in ids), reverse=True)


def _fetch(conn, ids, header=True):
    fields = '(UID FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[HEADER])' if header else '(UID BODY.PEEK[])'
    status, rows = conn.uid('FETCH', ','.join(map(str, ids)), fields)
    if status != 'OK':
        raise ExchangeError('IMAP 只读提取邮件失败。')
    result = {}
    for i, row in enumerate(rows):
        if not isinstance(row, tuple):
            continue  # 包括异步 FLAGS 通知
        meta, data = row
        # UID 可能跟在 literal 后面，此时 imaplib 将其放在下一项。
        if i + 1 < len(rows) and isinstance(rows[i + 1], bytes):
            meta += b' ' + rows[i + 1]
        uid = re.search(rb'\bUID (\d+)\b', meta, re.I)
        if uid and int(uid[1]) in ids:
            result[int(uid[1])] = (meta, data)
    return result


def _pop_index(conn):
    # 邮件序号会随会话改变；只使用当前 UIDL 快照映射，杜绝跨会话按序号误取。
    try:
        _, rows, _ = conn.uidl()
    except poplib.error_proto as e:
        if '[AUTH]' in str(e).upper():
            raise
        raise ExchangeError('POP3 需要 UIDL 才能稳定定位邮件。') from e
    index = {}
    for row in rows:
        number, uid = row.split()
        index[int(number)] = uid
    if len(set(index.values())) != len(rows):
        raise ExchangeError('POP3 UIDL 重复，无法唯一定位邮件。')
    _, sizes, _ = conn.list()
    lengths = {int(n): int(size) for n, size in (row.split() for row in sizes)}
    if lengths.keys() != index.keys():
        raise ExchangeError('POP3 邮件列表不一致，请重新查询。')
    return index, lengths


def _pop_header(conn, number):
    try:
        _, lines, _ = conn.top(number, 0)
    except poplib.error_proto as e:
        if '[AUTH]' in str(e).upper():
            raise
        raise ExchangeError('POP3 需要 TOP 只读邮件头；不回退为整封下载。') from e
    return b'\r\n'.join(lines) + b'\r\n\r\n'


def _key(cfg, value):
    # 绑定邮箱，避免切换账号后用旧 ID 定位到同序号的另一封邮件。
    scope = f"{cfg.protocol}:{getattr(cfg, 'email', '')}:{getattr(cfg, 'host', '')}:"
    # Base32 不含 0、1，不会被统一脱敏层误判成手机号；每 8 个字符分组。
    return _token(hashlib.sha256(scope.encode() + value).digest()[:16])


def _token(data):
    encoded = base64.b32encode(data).decode('ascii')
    return '.'.join(encoded[i:i + 8] for i in range(0, len(encoded), 8))


def _imap_id(cfg, folder, validity, uid):
    data = f'{validity}:{uid}:{folder}'.encode()
    return 'imap:' + _key(cfg, data) + ':' + _token(data)


def _parse_id(cfg, value):
    try:
        if len(value) > 8192:
            raise ValueError
        _, _, encoded = value.split(':', 2)
        validity, uid, folder = base64.b32decode(encoded.replace('.', '')).decode().split(':', 2)
        if not re.fullmatch(r'[1-9][0-9]{0,9}', uid) or value != _imap_id(cfg, folder, validity, uid):
            raise ValueError
        return folder, validity, int(uid)
    except ValueError as e:
        raise ExchangeError(_STALE) from e


class _HTMLText(HTMLParser):
    def __init__(self):
        super().__init__()
        self.hidden = 0
        self.parts = []

    def handle_starttag(self, tag, attrs):
        if tag in ('style', 'script', 'head'):
            self.hidden += 1
        elif tag in ('br', 'p', 'div', 'li', 'tr'):
            self.parts.append('\n')

    def handle_endtag(self, tag):
        if tag in ('style', 'script', 'head'):
            self.hidden = max(0, self.hidden - 1)

    def handle_data(self, data):
        if not self.hidden:
            self.parts.append(data)


def _mime(message: EmailMessage):
    """不遍历附加邮件的子树，避免将附件里的 text/plain 当成正文。"""
    attachments, bodies = [], {}

    def visit(part):
        name, kind = part.get_filename(), part.get_content_type()
        if name is not None or part.is_attachment() or part.get_content_maintype() == 'message':
            pass
        elif part.is_multipart():
            for child in part.iter_parts():
                visit(child)
            return
        elif kind in ('text/plain', 'text/html'):
            bodies.setdefault(kind, part)
            return
        attachments.append({'name': name, 'content_type': kind, 'size': None,
                            'is_inline': part.get_content_disposition() == 'inline',
                            'content_withheld': True})

    visit(message)
    part = bodies.get('text/plain')
    if part is None:
        part = bodies.get('text/html')
    if part is None:
        return '', attachments
    raw = part.get_payload(decode=True) or b''
    for charset in (part.get_content_charset(), 'utf-8', 'gb18030'):
        if charset:
            try:
                text = raw.decode(charset)
                break
            except (UnicodeError, LookupError):
                continue
    else:
        text = raw.decode('utf-8', 'replace')
    if part.get_content_type() == 'text/html':
        parser = _HTMLText()
        parser.feed(text)
        parser.close()
        text = ''.join(parser.parts).strip()
    return text, attachments


def _addresses(msg, name):
    return [{'name': addr.display_name or None, 'email': addr.addr_spec or None}
            for value in msg.get_all(name, []) for addr in value.addresses]


def _private(message):
    # 对重复 Subject 也取最严格结果；解码失败不能当作公开邮件。
    subjects = message.get_all('Subject', [''])
    return any(redact.is_confidential(str(s)) or '\ufffd' in str(s) for s in subjects)


@dataclass
class _Message:
    number: int
    size: int
    validity: str | None
    date: datetime | None
    item: dict[str, Any]
    text: str | None = None
    attachments: list = field(default_factory=list)
    withheld: str | None = None


def _summary(cfg, raw, folder, direction, number, *, validity=None, meta=b'', size=0, uid=None):
    if len(raw) > _MAX_HEADER:
        raise ExchangeError('邮件头过大，无法安全判断密件标识。')
    msg = BytesParser(policy=policy.default).parsebytes(raw, headersonly=True)
    zone = _zone(cfg)
    sent = _maildate(msg.get('Date'), zone)
    date, seen = sent, None
    if validity:
        msg_id = _imap_id(cfg, folder, validity, number)
        internal = re.search(rb'INTERNALDATE "([^"]+)"', meta, re.I)
        date = _maildate(internal[1].decode('ascii').replace('-', ' ', 2), zone) if internal else None
        flags = re.search(rb'FLAGS \(([^)]*)\)', meta, re.I)
        seen = b'\\seen' in flags[1].lower().split() if flags else None
        match = re.search(rb'RFC822\.SIZE (\d+)', meta, re.I)
        size = int(match[1]) if match else 0
    else:
        msg_id = 'pop3:' + _key(cfg, uid)
    author = next(iter(_addresses(msg, 'From')), None)
    item = {
        'id': msg_id, 'folder': folder, 'direction': direction,
        'subject': str(msg.get('Subject') or '(无主题)'),
        'sender': next(iter(_addresses(msg, 'Sender')), author), 'from_': author,
        'to': _addresses(msg, 'To'), 'cc': _addresses(msg, 'Cc'),
        'received': _iso(date), 'sent': _iso(sent), 'is_read': seen,
        'importance': msg.get('Importance'), 'has_attachments': None,
        'conversation_id': str(msg.get('References') or msg.get('In-Reply-To') or
                               msg.get('Message-ID') or '').split(' ')[0] or None,
        'is_confidential': _private(msg), 'preview': None,
    }
    return _Message(number, size, validity, date, item)


@dataclass
class _Scan:
    cfg: Any
    conn: Any
    selected: tuple | None = None
    remaining: int = _MAX_TOTAL
    gaps: set = field(default_factory=set)
    order: str = 'date_desc'
    more: bool = False

    def select(self, folder):
        if not self.selected or self.selected[0] != folder:
            self.selected = (folder, _select(self.conn, folder))
        return self.selected[1]

    def candidates(self, ids, maximum, page):
        if len(ids) <= maximum:
            return ids
        if page is None:
            self.gaps.add('候选邮件超过扫描上限，仅检查最新序号范围；时间窗可能不完整。')
            return ids[:maximum]
        # 大箱逐页读取，不把 offset 算进下载预算。UID/序号并非可靠的日期索引，
        # 不可将此捷径用于日期筛选或日报，也不能承诺全局时间顺序。
        offset, limit = page
        stop = offset + min(limit, maximum)
        self.more = len(ids) > stop
        self.order = 'uid_desc' if self.cfg.protocol == 'imap' else 'sequence_desc'
        return ids[offset:stop]

    def headers(self, folder, direction, start, end, unread, page):
        if self.cfg.protocol == 'pop3':
            index, sizes = _pop_index(self.conn)
            for n in self.candidates(sorted(index, reverse=True), _MAX_POP, page):
                yield _summary(self.cfg, _pop_header(self.conn, n), folder, direction,
                               n, size=sizes[n], uid=index[n])
            return
        validity = self.select(folder)
        ids = self.candidates(_imap_search(self.conn, start, end, unread), _MAX_IMAP, page)
        for i in range(0, len(ids), 50):
            batch = ids[i:i + 50]
            fetched = _fetch(self.conn, batch)
            for n in batch:
                if n not in fetched:
                    self.gaps.add('读取期间有邮件消失或无法提取。')
                    continue
                meta, raw = fetched[n]
                yield _summary(self.cfg, raw, folder, direction, n, validity=validity, meta=meta)

    def body(self, m):
        if m.text is not None or m.withheld:
            return
        if m.item['is_confidential']:
            m.withheld = '密件不提取正文和附件。'
        elif not 0 < m.size <= min(_MAX_MESSAGE, self.remaining):
            m.withheld = '邮件大小未知或已达单封/总下载上限。'
        else:
            self.remaining -= m.size
            if m.validity:
                if self.select(m.item['folder']) != m.validity:
                    raise ExchangeError(_STALE)
                fetched = _fetch(self.conn, [m.number], header=False)
                if m.number not in fetched:
                    raise ExchangeError(_STALE)
                raw = fetched[m.number][1]
            else:
                _, lines, _ = self.conn.retr(m.number)
                raw = b'\r\n'.join(lines) + b'\r\n'
            self.remaining -= max(0, len(raw) - m.size)
            if len(raw) > _MAX_MESSAGE or self.remaining < 0:
                m.withheld = '邮件超过下载上限。'
            else:
                message = BytesParser(policy=policy.default).parsebytes(raw)
                if _private(message):
                    m.item['is_confidential'] = True
                    m.withheld = '密件不返回正文和附件。'
                else:
                    text, m.attachments = _mime(message)
                    m.text = redact.scrub(text)
                    m.item['preview'] = m.text[:PREVIEW_LEN] or None
                    m.item['has_attachments'] = bool(m.attachments)
        if m.withheld:
            m.item['body_withheld'] = m.withheld


def _matches(term, addresses):
    return not term or any(term.casefold() in str(value).casefold()
                           for addr in addresses if addr for value in addr.values() if value)


def _query(cfg, cred, limit, offset, *, folder=None, start=None, end=None, unread=False,
           keyword=None, sender=None, recipient=None, person=None, digest=False):
    if cfg.protocol not in ('imap', 'pop3'):
        return _unsupported(cfg, 'SMTP 无法读取邮件，请使用 IMAP 或 POP3。')
    limit = _limit(cfg, limit, offset, digest=digest)
    name = (folder or '').casefold()
    if cfg.protocol == 'pop3' and (unread or (folder and name not in _INBOX)):
        return _unsupported(cfg, 'POP3 仅支持收件箱，不提供已读状态或已发送文件夹。')
    with transport.session(cfg, cred) as conn:
        scan = _Scan(cfg, conn)
        caps = capabilities(cfg)
        if cfg.protocol == 'pop3' or name in _INBOX:
            folders = [('INBOX', 'in')]
        elif folder and name not in _SENT:
            folders = [(folder, 'out' if folder == getattr(cfg, 'imap_sent', None) else None)]
        else:
            sent = _sent(cfg, conn)
            folders = [] if folder else [('INBOX', 'in')]
            if sent and sent.casefold() not in _INBOX:
                folders.append((sent, 'out'))
            elif folder:
                result = _unsupported(cfg, '未识别已发送文件夹，请配置 imap_sent。')
                result['capabilities']['sent'] = False
                return result
            else:
                caps['sent'] = False
                scan.gaps.add('未识别已发送文件夹，仅检查收件箱，请配置 imap_sent。')
        matches = []
        direct = folder and not any((start, end, keyword, sender, recipient, person))
        if direct and cfg.protocol == 'pop3':
            limit = min(limit, _MAX_POP)
        server_page = (offset, limit) if direct else None
        for mailbox, direction in folders:
            for m in scan.headers(mailbox, direction, start, end, unread, server_page):
                item = m.item
                if not m.date and (start or end):
                    scan.gaps.add('部分邮件缺少可靠时间，未计入时间窗。')
                    continue
                if (start and m.date < start) or (end and m.date > end):
                    continue
                if unread and item['is_read'] is not False:
                    if item['is_read'] is None:
                        scan.gaps.add('部分邮件缺少未读标志。')
                    continue
                authors, recipients = [item['sender'], item['from_']], item['to'] + item['cc']
                if not (_matches(sender, authors) and _matches(recipient, recipients)
                        and _matches(person, authors + recipients)):
                    continue
                if keyword and keyword.casefold() not in item['subject'].casefold():
                    scan.body(m)
                    if m.withheld and not item['is_confidential']:
                        scan.gaps.add('部分正文不可搜索，结果可能不完整。')
                    if not m.text or keyword.casefold() not in m.text.casefold():
                        continue
                matches.append(m)
        warnings = []
        if scan.order == 'date_desc':
            floor = datetime.min.replace(tzinfo=timezone.utc)
            matches.sort(key=lambda m: m.date or floor, reverse=True)
            page = matches[offset:offset + limit]
            more = len(matches) > offset + limit
        else:
            warnings.append('大文件夹按 UID 或邮件序号倒序分页，不保证按时间排序。')
            page, more = matches, scan.more
        # 按文件夹批量切换，避免按时间交错的邮件逐封 EXAMINE。
        for m in sorted(page, key=lambda m: m.item['folder']):
            scan.body(m)
        skipped = sum(bool(m.withheld) and not m.item['is_confidential'] for m in page)
        if skipped:
            warnings.append(f'{skipped} 封邮件因大小或下载预算未提取正文，仅返回邮件头。')
        result = {'protocol': cfg.protocol, 'capabilities': caps, 'order_by': scan.order,
                  'count': len(page), 'limit': limit, 'offset': offset,
                  'has_more': more, 'truncated': bool(scan.gaps) or more,
                  'warnings': sorted(scan.gaps) + warnings, 'items': [m.item for m in page]}
        if folder:
            result['folder'] = folders[0][0]
        return result


def list_inbox(cfg: Any, cred: Any, limit: int = 50, offset: int = 0,
               unread_only: bool = False) -> dict[str, Any]:
    return {**_query(cfg, cred, limit, offset, folder='INBOX', unread=unread_only),
            'unread_only': unread_only}


def list_sent(cfg: Any, cred: Any, limit: int = 50, offset: int = 0) -> dict[str, Any]:
    return _query(cfg, cred, limit, offset, folder='sent')


def list_folder(cfg: Any, cred: Any, folder_name: str, limit: int = 50,
                offset: int = 0) -> dict[str, Any]:
    return _query(cfg, cred, limit, offset, folder=folder_name or 'INBOX')


def list_folders(cfg: Any, cred: Any) -> dict[str, Any]:
    if cfg.protocol not in ('imap', 'pop3'):
        return _unsupported(cfg, 'SMTP 不提供邮件文件夹。')
    with transport.session(cfg, cred) as conn:
        if cfg.protocol == 'pop3':
            folders, total = ['INBOX'], conn.stat()[0]
        else:
            folders, total = list(_folders(conn)), None
    rows = [{'name': name, 'absolute': name, 'total_count': total, 'unread_count': None}
            for name in folders[:_MAX_ITEMS]]
    return {'count': len(rows), 'folders': rows, 'truncated': len(folders) > len(rows),
            'capabilities': capabilities(cfg)}


def search_mail(cfg: Any, cred: Any, keyword: str | None = None, sender: str | None = None,
                recipient: str | None = None, since: str | None = None, until: str | None = None,
                folder_name: str | None = None, limit: int = 50, offset: int = 0,
                unread_only: bool = False) -> dict[str, Any]:
    days = None if any((keyword, sender, recipient, since, until)) else 30
    start, end = _bounds(cfg, since, until, days)
    result = _query(cfg, cred, limit, offset, folder=folder_name, start=start, end=end,
                    unread=unread_only, keyword=keyword, sender=sender, recipient=recipient)
    result['criteria'] = {'keyword': keyword, 'sender': sender, 'recipient': recipient,
                          'since': _iso(start), 'until': _iso(end), 'folder': folder_name,
                          'unread_only': unread_only}
    return result


def list_calendar(cfg: Any, cred: Any, since: str | None = None, until: str | None = None,
                  days: int = 7, limit: int = 50, offset: int = 0) -> dict[str, Any]:
    return _unsupported(cfg, '本协议不支持日历查询。')


def _timeline(cfg, cred, since, until, days, limit, person=None):
    start, end = _bounds(cfg, since, until, days)
    result = _query(cfg, cred, limit, 0, start=start, end=end, person=person, digest=True)
    if result.get('ok') is False:
        return result
    timeline, per_day = [], {}
    for item in result.pop('items'):
        at = item['received']
        timeline.append({'kind': 'mail', 'at': at, **item})
        per_day.setdefault(at[:10], {'mail': 0, 'event': 0})['mail'] += 1
    result.update(since=_iso(start), until=_iso(end), mail_count=len(timeline), event_count=0,
                  timeline=timeline, per_day=dict(sorted(per_day.items())))
    return result


def person_timeline(cfg: Any, cred: Any, person: str, since: str | None = None,
                    until: str | None = None, days: int = 30, mail_limit: int = 30,
                    event_limit: int = 30) -> dict[str, Any]:
    if not person.strip():
        raise ExchangeError('请提供姓名或邮箱。')
    result = _timeline(cfg, cred, since, until, days, mail_limit, person.strip())
    return {**result, 'person': person, 'resolved_addresses': []}


def timespan_digest(cfg: Any, cred: Any, since: str | None = None, until: str | None = None,
                    days: int = 7, mail_limit: int = 50, event_limit: int = 50) -> dict[str, Any]:
    return _timeline(cfg, cred, since, until, days, mail_limit)


def get_message(cfg: Any, cred: Any, message_id: str, body_len: int = 4000) -> dict[str, Any]:
    if cfg.protocol not in ('imap', 'pop3'):
        return _unsupported(cfg, 'SMTP 无法读取邮件。')
    if body_len < 0:
        raise ExchangeError('body_len 不能为负。')
    if cfg.protocol == 'imap':
        folder, validity, number = _parse_id(cfg, message_id)
    elif not re.fullmatch(r'pop3:(?:[A-Z2-7]{8}\.){3}[A-Z2-7]{2}={6}', message_id):
        raise ExchangeError(_STALE)
    with transport.session(cfg, cred) as conn:
        scan = _Scan(cfg, conn)
        if cfg.protocol == 'imap':
            if scan.select(folder) != validity:
                raise ExchangeError(_STALE)
            fetched = _fetch(conn, [number])
            if number not in fetched:
                raise ExchangeError(_STALE)
            meta, raw = fetched[number]
            direction = 'in' if folder.casefold() in _INBOX else None
            if folder.casefold() in _SENT or folder == getattr(cfg, 'imap_sent', None):
                direction = 'out'
            m = _summary(cfg, raw, folder, direction, number, validity=validity, meta=meta)
        else:
            index, sizes = _pop_index(conn)
            number = next((n for n, uid in index.items() if 'pop3:' + _key(cfg, uid) == message_id), None)
            if number is None:
                raise ExchangeError(_STALE)
            m = _summary(cfg, _pop_header(conn, number), 'INBOX', 'in', number,
                         size=sizes[number], uid=index[number])
        scan.body(m)
        n = min(body_len, _MAX_BODY)
        body = m.text[:n] if m.text is not None else None
        return {**m.item, 'body': body, 'preview': body or None, 'body_withheld': m.withheld,
                'body_truncated': len(m.text or '') > n, 'attachments': m.attachments}


_QUERIES = {fn.__name__: fn for fn in (list_inbox, list_sent, list_folder, list_folders,
            search_mail, list_calendar, person_timeline, timespan_digest, get_message)}


def dispatch(name, cfg, cred, *args, **kwargs):
    if name not in _QUERIES:
        raise ExchangeError('未知的只读查询。')
    return _QUERIES[name](cfg, cred, *args, **kwargs)
