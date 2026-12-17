"""Single-message loopback peers. Unknown commands fail the test, even on logout."""

import ipaddress
import socketserver
import ssl
import sys
import threading
from contextlib import contextmanager, ExitStack
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

HOST = '127.0.0.1'
HEADER = (b'From: sender@example.test\r\nTo: reader@example.test\r\n'
          b'Date: Thu, 17 Dec 2026 12:00:00 +0800\r\nSubject: Local fixture\r\n\r\n')
MESSAGE = HEADER + b'Local test body\r\n'
SIZE = str(len(MESSAGE)).encode()


def contexts(directory):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, HOST)])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(HOST))]), False)
            .sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM))
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    pem = Path(directory, 'peer.pem')
    pem.write_bytes(cert + key.private_bytes(serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    server.load_cert_chain(pem)
    pem.unlink()
    return server, ssl.create_default_context(cadata=cert.decode('ascii'))


def imap(command, args):
    if command == 'CAPABILITY':
        return b'* CAPABILITY IMAP4rev1 STARTTLS\r\n'
    if command == 'EXAMINE':
        return b'* 1 EXISTS\r\n* OK [UIDVALIDITY 42] stable\r\n'
    if command == 'LOGOUT':
        return b'* BYE done\r\n'
    if command in ('LOGIN', 'STARTTLS'):
        return b''
    if command != 'UID':
        raise AssertionError(command)
    if args == b'SEARCH ALL':
        return b'* SEARCH 1\r\n'
    if args == b'FETCH 1 (UID FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[HEADER])':
        fields = b'FLAGS () INTERNALDATE "17-Dec-2026 12:00:00 +0800" RFC822.SIZE ' + SIZE + b' BODY[HEADER]'
        data = HEADER
    elif args == b'FETCH 1 (UID BODY.PEEK[])':
        fields, data = b'BODY[]', MESSAGE
    else:
        raise AssertionError('Unexpected UID operation; only SEARCH and read-only FETCH allowed')
    return b'* 1 FETCH (UID 1 %s {%d}\r\n%s)\r\n' % (fields, len(data), data)


POP = {'CAPA': b'+OK\r\nSTLS\r\n.', 'STLS': b'+OK', 'USER': b'+OK', 'PASS': b'+OK',
       'STAT': b'+OK 1 ' + SIZE, 'LIST': b'+OK\r\n1 ' + SIZE + b'\r\n.',
       'UIDL': b'+OK\r\n1 local-id\r\n.', 'TOP': b'+OK\r\n' + HEADER + b'.',
       'RETR': b'+OK\r\n' + MESSAGE + b'.'}
SMTP = {'EHLO': b'250-localhost\r\n250 AUTH PLAIN', 'STARTTLS': b'220 Ready',
        'AUTH': b'235 Authenticated', 'QUIT': b'221 Bye'}


class Peer(socketserver.BaseRequestHandler):
    def handle(self):
        srv = self.server
        sock = self.request
        sock.settimeout(4)
        with ExitStack() as stack:
            def upgrade():
                return stack.enter_context(srv.tls.wrap_socket(sock, server_side=True))

            if srv.security == 'ssl':
                sock = upgrade()
            reader = stack.enter_context(sock.makefile('rb'))
            sock.sendall({'imap': b'* OK ready', 'pop3': b'+OK', 'smtp': b'220 localhost'}[srv.protocol] + b'\r\n')
            while line := reader.readline(4096):
                if srv.protocol == 'imap':
                    tag, line = line.split(b' ', 1)
                verb, _, args = line.rstrip(b'\r\n').partition(b' ')
                cmd = verb.decode('ascii').upper()
                srv.commands.append(cmd)  # never keep authentication arguments
                secure = isinstance(sock, ssl.SSLSocket)
                if not secure and cmd not in ('EHLO', 'CAPA', 'CAPABILITY', 'STARTTLS', 'STLS'):
                    raise AssertionError('Command before TLS: ' + cmd)
                if srv.protocol == 'imap':
                    response = imap(cmd, args) + tag + b' OK done'
                elif srv.protocol == 'pop3':
                    response = POP[cmd]
                elif cmd == 'EHLO' and not secure:
                    response = b'250-localhost\r\n250 STARTTLS'
                else:
                    response = SMTP[cmd]
                sock.sendall(response + b'\r\n')
                if cmd in ('LOGOUT', 'QUIT'):
                    return
                if cmd in ('STARTTLS', 'STLS'):
                    reader.close()
                    sock = upgrade()
                    reader = stack.enter_context(sock.makefile('rb'))


@contextmanager
def peer(protocol, security, tls):
    errors = []
    with socketserver.TCPServer((HOST, 0), Peer) as srv:
        srv.protocol, srv.security, srv.tls = protocol, security, tls
        srv.commands = []
        srv.handle_error = lambda *_: errors.append(sys.exc_info()[1])
        thread = threading.Thread(target=srv.serve_forever, args=(0.02,))
        thread.start()
        try:
            yield srv.server_address[1], srv.commands
        finally:
            srv.shutdown()
            thread.join()
            if errors:
                raise errors[0]
