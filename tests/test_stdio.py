"""Exercise the real stdio process from outside the checkout, without an account."""
import asyncio
from pathlib import Path
import sys
import tempfile
import unittest

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


class StdioContract(unittest.IsolatedAsyncioTestCase):
    async def test_first_use_without_browser(self):
        with tempfile.TemporaryDirectory() as home:
            params = StdioServerParameters(
                command=sys.executable,
                args=[str(Path(__file__).resolve().parents[1] / "server.py")],
                cwd=home,
                env={"MAIL_MCP_HOME": home, "MAIL_MCP_NO_BROWSER": "1",
                     "MAIL_MCP_AUTO_SETUP": "0", "PYTHONUTF8": "1"},
            )
            async with asyncio.timeout(60), stdio_client(params) as streams:
                async with ClientSession(*streams) as session:
                    hello = await session.initialize()
                    self.assertEqual(hello.serverInfo.name, "mail-mcp")
                    tools = (await session.list_tools()).tools
                    names = {t.name for t in tools}
                    self.assertTrue({"setup_credential", "verify_connection", "credential_status",
                                     "list_inbox", "get_message", "timespan_digest"} <= names)
                    for tool in tools:
                        self.assertNotRegex(tool.name, r"^(send|reply|forward|delete|move|create|mark|draft)")
                        fields = tool.inputSchema.get("properties", {})
                        self.assertFalse({"password", "username", "secret", "token"} & fields.keys())
                    status = await session.call_tool("credential_status", {})
                    self.assertFalse(status.isError)
                    self.assertFalse(status.structuredContent["credential_saved"])
                    inbox = await session.call_tool("list_inbox", {"limit": 1})
                    self.assertFalse(inbox.isError)
                    self.assertTrue(inbox.structuredContent["need_credential"])
                    self.assertFalse(list(Path(home).rglob("*.dpapi")))
