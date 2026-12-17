"""Build the Windows console executable in ../mail-build (never in the checkout).

Use a fresh Windows Python 3.12 venv, not one with mail-mcp installed:
    python -m pip install -r requirements.txt -r packaging/requirements-build.txt
    python -I build_windows.py

Distribute dist/mail-mcp/ as a unit (mail-mcp.exe + _internal/). Stage the
external mail-mcp.json separately, never inside this disposable build tree.
"""
from __future__ import annotations

import os
import subprocess
import sys
import time
from importlib.util import find_spec
from pathlib import Path


ROOT = Path(__file__).resolve().parent
OUTPUT = ROOT.parent / "mail-build"
ASSETS = ("form.html", "form.css", "form.js", "logo.svg")


def main() -> None:
    if sys.platform != "win32" or sys.version_info[:2] != (3, 12) or sys.prefix == sys.base_prefix:
        raise SystemExit("Use a clean Windows Python 3.12 virtual environment.")
    for module in ("server", "exmcp"):
        spec = find_spec(module)
        if spec and (not spec.origin or not Path(spec.origin).is_relative_to(ROOT)):
            raise SystemExit(f"Unexpected {module} installation; use a fresh venv without mail-mcp.")

    OUTPUT.mkdir(exist_ok=True)
    # Compile the UI into the executable's Python archive, not loose templates
    # or scripts under _internal. No configuration is included in this module.
    generated = OUTPUT / "generated"
    generated.mkdir(exist_ok=True)
    data = {name: (ROOT / "exmcp" / "assets" / name).read_bytes() for name in ASSETS}
    (generated / "_mail_mcp_assets.py").write_text(f"ASSETS = {data!r}\n", encoding="ascii")
    args = [
        sys.executable, "-s", "-P", "-B", "-m", "PyInstaller",
        "--onedir", "--console", "--noupx", "--clean", "--noconfirm",
        "--name", "mail-mcp", "--paths", str(ROOT), "--paths", str(generated),
        "--specpath", str(OUTPUT), "--workpath", str(OUTPUT / "work"),
        "--distpath", str(OUTPUT / "dist"),
        "--hidden-import", "anyio._backends._asyncio",
        "--hidden-import", "fastmcp.server.server",
    ]
    for package in ("fastmcp", "exchangelib", "tzdata"):
        args.extend(["--collect-data", package])
    for package in ("fastmcp", "fastmcp-slim", "mcp", "exchangelib", "tzdata"):
        args.extend(["--copy-metadata", package])
    args.append(str(ROOT / "packaging" / "windows_entry.py"))

    env = {key: value for key, value in os.environ.items()
           if not key.startswith(("PYTHON", "FASTMCP_"))}
    env.update(PYTHONHASHSEED="0", PYTHONUTF8="1", PYTHONDONTWRITEBYTECODE="1",
               PYINSTALLER_CONFIG_DIR=str(OUTPUT / "cache"), FASTMCP_ENV_FILE=os.devnull,
               PYDANTIC_DISABLE_PLUGINS="__all__", FASTMCP_CHECK_FOR_UPDATES="off")
    env.setdefault("SOURCE_DATE_EPOCH", "1767225600")  # 2026-01-01 UTC; stable PE timestamp
    start = time.monotonic()
    subprocess.run(args, cwd=OUTPUT, env=env, check=True)
    exe = OUTPUT / "dist" / "mail-mcp" / "mail-mcp.exe"
    print(f"Built {exe} ({exe.stat().st_size:,} bytes) in {time.monotonic() - start:.1f}s")


if __name__ == "__main__":
    main()
