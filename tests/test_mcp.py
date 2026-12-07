import asyncio
import json
import sys
from pathlib import Path

from mcp import Client, StdioServerParameters

from get_offsets.server import create_server
from get_offsets.workspace import Workspace

EXAMPLES = Path(__file__).parents[1] / "examples" / "artifacts"
TOOLS = {"capabilities", "inspect_binary", "scan_signature", "read_hex", "resolve_rel32",
         "query_offsets", "compare_offsets", "discover_build", "import_apk",
         "run_il2cpp_dump", "validate_offsets", "import_ipa", "analyze_executable",
         "extract_pe_symbols", "search_strings", "disassemble"}


def test_protocol():
    async def scenario():
        async with Client(create_server(Workspace(EXAMPLES))) as client:
            listing = await client.list_tools()
            assert {tool.name for tool in listing.tools} == TOOLS
            result = await client.call_tool("query_offsets", {"path": "dump.cs", "search": "health"})
            assert not result.is_error
            assert result.structured_content["total"] == 1
            discovery = await client.call_tool("discover_build", {})
            assert len(discovery.structured_content["dumps"]) == 1
            unconfigured = await client.call_tool("run_il2cpp_dump", {
                "binary_path": "absent", "metadata_path": "absent", "game": "Demo", "build": "1"})
            assert unconfigured.structured_content["status"] == "tool_not_configured"
            resource = await client.read_resource("offsets://workflow")
            assert "SHA-256" in resource.contents[0].text
            prompt = await client.get_prompt("analyze_artifact", {"path": "dump.cs"})
            assert "dump.cs" in prompt.messages[0].content.text
            error = await client.call_tool("read_hex", {"path": "../README.md", "file_offset": 0})
            assert not error.is_error
            assert error.structured_content["status"] == "rejected"
            assert error.structured_content["error"]["code"] == "outside_artifact_root"
            assert "Copy" in error.structured_content["recovery"]
            missing = await client.call_tool("inspect_binary", {"path": "absent.exe"})
            assert missing.structured_content["error"]["code"] == "artifact_not_found"
            assert (await client.call_tool("capabilities", {})).structured_content["version"] == "0.2.1"
    asyncio.run(scenario())


def test_stdio_subprocess():
    async def scenario():
        params = StdioServerParameters(command=sys.executable,
                                      args=["-m", "get_offsets.server", "--root", str(EXAMPLES)])
        async with Client(params) as client:
            listing = await client.list_tools()
            assert {tool.name for tool in listing.tools} == TOOLS
            result = await client.call_tool("capabilities", {})
            assert not result.is_error
            assert result.structured_content["transport"] == "stdio"
            schema = await client.read_resource("offsets://snapshot-schema")
            assert json.loads(schema.contents[0].text)["schema_version"] == 1
    asyncio.run(scenario())
