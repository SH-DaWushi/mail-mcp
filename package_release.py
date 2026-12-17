"""Assemble a Windows release from reviewed inputs, never by zipping a work tree.

Run with the same isolated interpreter that built mail-mcp.exe. Only use a clean
build environment: the notice includes the license files of its dependencies.
"""
from __future__ import annotations

import hashlib
import json
import struct
import sys
import zipfile
from importlib import metadata
from pathlib import Path

ROOT = Path(__file__).resolve().parent
OUT = ROOT.parent / 'mail-build'


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def notices() -> bytes:
    sections = ['Third-party notices for the Windows runtime and its build environment.\n'
                'Not all listed dependencies are included in the executable.\n',
                f'CPython {sys.version.split()[0]}',
                (Path(sys.base_prefix) / 'LICENSE.txt').read_text(encoding='utf-8')]
    for dist in sorted(metadata.distributions(), key=lambda d: d.name.casefold()):
        if dist.name.lower() in {'pip', 'mail-mcp'}:
            continue
        sections.append(f'=== {dist.name} {dist.version} ===')
        if dist.name.casefold() == 'fastmcp-slim':
            sections.append('See the FastMCP license above.')
            continue
        files = [p for p in dist.files or () if '.dist-info/' in str(p) and
                 ('licenses/' in str(p).lower() or p.name.lower().startswith(
                     ('license', 'licence', 'notice', 'copying', 'copyright')))]
        if not files:
            raise SystemExit(f'Review missing license for {dist.name}')
        for path in files:
            data = Path(dist.locate_file(path)).read_bytes()
            if b'\x00' in data:
                raise SystemExit(f'Review non-text license for {dist.name}')
            sections.append(path.name + '\n' + data.decode('utf-8-sig', errors='replace'))
    return '\n\n'.join(sections).encode('utf-8')


def main() -> None:
    app = OUT / 'dist' / 'mail-mcp'
    exe = (app / 'mail-mcp.exe').read_bytes()
    pe = struct.unpack_from('<I', exe, 0x3c)[0]
    if exe[:2] != b'MZ' or exe[pe:pe+6] != b'PE\x00\x00\x64\x86':
        raise SystemExit('Expected an x64 Windows executable')
    config = (ROOT / 'mail-mcp.json').read_bytes()
    if json.loads(config) != dict(mode='interactive', connection={}, email_domains=[], private_subjects=[]):
        raise SystemExit('Only the neutral interactive example may be published')
    payload = {name: (ROOT / name).read_bytes() for name in (
        'LICENSE', 'NOTICE', 'README.md', 'SECURITY.md', 'docs/deployment.md',
        'docs/login.png', 'docs/managed.png', 'docs/imap.png', 'docs/mobile.png')}
    payload.update({'mail-mcp.exe': exe, 'mail-mcp.json': config,
                    'logo.svg': (ROOT / 'exmcp/assets/logo.svg').read_bytes(),
                    'THIRD-PARTY-NOTICES.txt': notices()})
    runtime = app / '_internal'
    if not (runtime / 'python312.dll').is_file():
        raise SystemExit('Missing Windows runtime')
    for path in sorted(runtime.rglob('*')):
        name = path.relative_to(app).as_posix()
        if path.is_symlink() or path.is_junction() or not path.resolve().is_relative_to(app.resolve()):
            raise SystemExit(f'Unexpected link: {name}')
        if path.is_dir():
            continue
        if (path.suffix.lower() in {'.py', '.pyc', '.pyo', '.key', '.dpapi', '.eml', '.log', '.sqlite'}
                or path.name.lower() in {'form.html', 'form.css', 'form.js', 'mail-mcp.json', '.env'}):
            raise SystemExit(f'Unexpected release resource: {name}')
        payload[name] = path.read_bytes()
    manifest = ''.join(f'{sha(data)}  {name}\n' for name, data in sorted(payload.items()))
    payload['SHA256SUMS.txt'] = manifest.encode('utf-8')
    from runpy import run_path
    version = run_path(str(ROOT / 'exmcp/__init__.py'))['__version__']
    target = OUT / f'mail-mcp-v{version}-windows-x64.zip'
    with zipfile.ZipFile(target, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in sorted(payload.items()):
            archive.writestr('mail-mcp/' + name, data)
    with zipfile.ZipFile(target) as archive:
        if archive.testzip() or any(archive.read('mail-mcp/' + name) != data
                                   for name, data in payload.items()):
            raise SystemExit('Release archive failed verification')
    digest = f'{sha(target.read_bytes())}  {target.name}\n'
    target.with_suffix('.zip.sha256').write_text(digest, encoding='ascii')
    print(digest, f'{sha(exe)}  mail-mcp.exe', sep='')


if __name__ == '__main__':
    main()
