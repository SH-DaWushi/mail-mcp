"""Offline smoke test for a trusted Windows x64 onedir build (CPython 3.12+, stdlib only)."""
from __future__ import annotations

import argparse
import asyncio
from contextlib import contextmanager
import ctypes as ct
from ctypes import wintypes as wt
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile


TIMEOUT = 90  # Includes extraction, all requests and shutdown, per launch.
LIMIT = 256 * 1024
MARKER = "offline-canary"
POLICY = {
    "mode": "managed", "email_domains": [f"{MARKER}.invalid"],
    "private_subjects": [f"{MARKER}-private"],
    "connection": {"protocol": "imap", "host": f"imap.{MARKER}.invalid",
                   "port": 993, "security": "ssl"},
}
TOOLS = {
    "configure", "setup_credential", "credential_status", "clear_credential", "verify_connection",
    "list_inbox", "list_sent", "list_folder", "list_folders", "search_mail", "get_message",
    "list_calendar", "person_timeline", "timespan_digest", "readonly_policy", "security_policy",
    "selftest_readonly",
}


class SmokeError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise SmokeError(message)


def check_pe(exe):
    with exe.open("rb") as f:
        require(f.read(2) == b"MZ", "not an EXE")
        f.seek(60)
        f.seek(int.from_bytes(f.read(4), "little"))
        header = f.read(96)
    require(header[:6] == b"PE\0\0\x64\x86" and header[24:26] == b"\x0b\x02"
            and header[92:94] == b"\x03\x00", "expected an x64 Windows console EXE")


class JobLimits(ct.Structure):
    # JOBOBJECT_EXTENDED_LIMIT_INFORMATION, including the embedded basic limits.
    _fields_ = [("times", ct.c_int64 * 2), ("flags", wt.DWORD),
                ("working_sets", ct.c_size_t * 2), ("active", wt.DWORD),
                ("affinity", ct.c_size_t), ("priority", wt.DWORD), ("scheduling", wt.DWORD),
                ("io", ct.c_uint64 * 6), ("memory", ct.c_size_t * 4)]


class JobAccounting(ct.Structure):
    _fields_ = [("times", ct.c_int64 * 4), ("faults", wt.DWORD), ("total", wt.DWORD),
                ("active", wt.DWORD), ("terminated", wt.DWORD)]


@contextmanager
def onedir_job(pid):
    """One process per launch; disallow recursive workers and kill on cancellation."""
    api = ct.WinDLL("kernel32", use_last_error=True)
    api.CreateJobObjectW.restype = api.OpenProcess.restype = wt.HANDLE

    def checked(value):
        if not value:
            raise ct.WinError(ct.get_last_error())
        return value

    job = wt.HANDLE(checked(api.CreateJobObjectW(None, None)))
    try:
        limits = JobLimits(flags=0x2000 | 0x8, active=1)  # KILL_ON_JOB_CLOSE | ACTIVE_PROCESS
        checked(api.SetInformationJobObject(job, 9, ct.byref(limits), ct.sizeof(limits)))
        process = wt.HANDLE(checked(api.OpenProcess(0x101, False, pid)))  # SET_QUOTA | TERMINATE
        try:
            checked(api.AssignProcessToJobObject(job, process))
        finally:
            api.CloseHandle(process)
        yield
        counts = JobAccounting()
        checked(api.QueryInformationJobObject(job, 1, ct.byref(counts), ct.sizeof(counts), None))
        require(counts.total == 1, f"unexpected onedir process count: {counts.total}")
    finally:
        api.CloseHandle(job)


def environment(work):
    # Do not inherit mail settings, proxy settings, Python paths or another bundle's _PYI_*.
    root = os.environ["SystemRoot"]
    return {
        "SystemRoot": root, "WINDIR": root, "PATH": root + "\\System32;" + root,
        "TEMP": str(work), "TMP": str(work), "USERPROFILE": str(work),
        "APPDATA": str(work), "LOCALAPPDATA": str(work), "MAIL_MCP_HOME": str(work / "data"),
        "MAIL_MCP_NO_BROWSER": "1", "MAIL_MCP_AUTO_SETUP": "0", "PYTHONUTF8": "1",
    }


def clean(data):
    require(MARKER.encode() not in data.lower(), "configuration value leaked to output")
    require(b"Traceback (most recent call last)" not in data, "unexpected traceback")
    return data


async def remainder(stream):
    data = bytearray()
    while chunk := await stream.read(8192):
        data.extend(chunk)
        require(len(data) < LIMIT, "excessive process output")
    return clean(data)


async def session(proc):
    async def rpc(method, params, request_id=None):
        request = {"jsonrpc": "2.0", "method": method, "params": params}
        if request_id is not None:
            request["id"] = request_id
        proc.stdin.write(json.dumps(request).encode() + b"\n")
        await proc.stdin.drain()
        if request_id is None:
            return
        line = clean(await proc.stdout.readline())
        require(line.endswith(b"\n"), f"{method}: missing response")
        response = json.loads(line)
        require(response.get("jsonrpc") == "2.0" and response.get("id") == request_id
                and "result" in response and "error" not in response, f"{method}: invalid reply")
        return response["result"]

    async def call(name, request_id, **arguments):
        result = await rpc("tools/call", {"name": name, "arguments": arguments}, request_id)
        require(not result.get("isError") and "structuredContent" in result, f"{name}: tool error")
        return result["structuredContent"]

    hello = await rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                      "clientInfo": {"name": "offline-smoke", "version": "1"}}, 1)
    require(hello["serverInfo"]["name"] == "mail-mcp" and "tools" in hello["capabilities"],
            "unexpected MCP server")
    await rpc("notifications/initialized", {})
    tools = (await rpc("tools/list", {}, 2))["tools"]
    require(len(tools) == 17 and {tool["name"] for tool in tools} == TOOLS, "tool set changed")
    for tool in tools:
        fields = tool["inputSchema"].get("properties", {})
        require(not {"password", "username", "secret", "token"}.intersection(fields),
                "credential input exposed in tool schema")
    status = await call("credential_status", 3)
    require(status["ok"] is True and status["credential_saved"] is False
            and status["credential"] is None, "expected a fresh profile")
    for index, name in enumerate(("verify_connection", "list_inbox"), 4):
        result = await call(name, index)
        require(result["ok"] is False and result["need_credential"] is True,
                f"{name}: expected missing credentials")
    locked = await call("configure", 6, max_items=123)
    require(locked["ok"] is False and locked["kind"] == "configuration_locked",
            "frozen configuration not locked")


async def launch(exe, label, *args, reject=False, stdio=False):
    work = exe.parent.parent / label
    work.mkdir()
    # A valid decoy must neither rescue a missing policy nor override the real one.
    (work / "mail-mcp.json").write_text('{"mode":"interactive"}', encoding="utf-8")
    proc = None
    try:
        async with asyncio.timeout(TIMEOUT):
            # Inherit the test runner's console. CREATE_NO_WINDOW may add a hidden
            # console host to the job, which would invalidate the process count.
            proc = await asyncio.create_subprocess_exec(
                str(exe), *args, cwd=work, env=environment(work), limit=LIMIT,
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            with onedir_job(proc.pid):
                if stdio:
                    await session(proc)
                proc.stdin.close()  # EOF, not an explicit kill or shutdown request.
                out, err, code = await asyncio.gather(
                    remainder(proc.stdout), remainder(proc.stderr), proc.wait())
        require(not any(work.rglob("*.dpapi")), "unexpected credential file")
        if reject:
            require(code == 2 and not out, "invalid policy did not fail closed")
            error = json.loads(err)
            require(error["ok"] is False and error["kind"] == "deployment", "wrong error type")
        else:
            require(code == 0, f"unexpected exit code {code}")
            if stdio:
                require(not out, "unexpected output after EOF")
            else:
                result = json.loads(out)
                require(result["ok"] is True, "CLI check failed")
                if args == ("--check-config",):
                    require(result["mode"] == "managed" and result["protocol"] == "imap"
                            and result["email_domain_count"] == result["private_subject_count"] == 1,
                            "wrong configuration summary")
                else:
                    require(all(result[key] is True for key in (
                        "guard_active", "all_passed", "ui_ready", "dpapi_ready"
                    )) and result["results"], "offline selftest failed")
    except Exception as exc:
        # Never print raw process output, request data or exception payloads.
        reason = str(exc) if isinstance(exc, SmokeError) else type(exc).__name__
        raise SmokeError(f"{label}: {reason}") from None
    finally:
        if proc is not None and proc.returncode is None:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            await asyncio.wait_for(proc.wait(), 10)
    print(f"PASS {label}", flush=True)


async def run(exe):
    config = exe.with_suffix(".json")
    await launch(exe, "missing", reject=True)
    config.write_text('{"mode": "' + MARKER, encoding="utf-8")
    await launch(exe, "malformed", "--check-config", reject=True)
    broken = {**POLICY, "connection": {"protocol": "imap"}}
    config.write_text(json.dumps(broken), encoding="utf-8")
    await launch(exe, "incomplete", reject=True)
    config.write_text(json.dumps(POLICY), encoding="utf-8")
    await launch(exe, "check-config", "--check-config")
    await launch(exe, "selftest", "--selftest")
    for batch in (1, 2):
        await asyncio.gather(*(launch(exe, f"stdio-{batch}-{i}", stdio=True) for i in (1, 2)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path, help="absolute path to a trusted mail-mcp.exe beside _internal")
    source = parser.parse_args().exe
    if os.name != "nt" or sys.version_info < (3, 12):
        parser.error("requires Windows and Python 3.12+")
    if not source.is_absolute() or source.suffix.lower() != ".exe" or not source.is_file():
        parser.error("expected an existing EXE at an absolute path")
    runtime = source.parent / "_internal"
    if not runtime.is_dir():
        parser.error("missing _internal beside the EXE; provide a complete onedir build")
    workspace = Path.cwd().resolve()
    if workspace.is_relative_to(source.parent.resolve()):
        parser.error("run from a writable workspace outside the build directory")
    try:
        with tempfile.TemporaryDirectory(prefix="邮箱 验收 ", dir=workspace) as root:
            exe = Path(root) / "独立 安装" / "mail-mcp.exe"
            exe.parent.mkdir()
            shutil.copyfile(source, exe)
            check_pe(exe)
            shutil.copytree(runtime, exe.parent / "_internal")
            asyncio.run(run(exe))
    except Exception as exc:
        print("FAIL", str(exc) if isinstance(exc, SmokeError) else type(exc).__name__, file=sys.stderr)
        return 1
    print("PASS offline: 17 tools, 4 stdio sessions, clean EOF")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
