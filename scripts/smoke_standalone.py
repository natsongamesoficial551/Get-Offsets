"""Exercise the frozen server with no Python/uv executable discovery available."""

import asyncio
import ctypes
import json
import os
import sys
import tempfile
from pathlib import Path

from mcp import Client, StdioServerParameters


async def check(executable: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="get-offsets-smoke-") as directory:
        base = Path(directory)
        selected = base / "another folder with spaces"
        selected.mkdir()
        (selected / "sample.bin").write_bytes(b"ABCD")
        (selected / "code.bin").write_bytes(b"\xc3")
        env = dict(os.environ)
        env.pop("GET_OFFSETS_ROOT", None)
        env["LOCALAPPDATA"] = str(base / "user data")
        env["PATH"] = str(Path(os.environ["SystemRoot"]) / "System32")
        params = StdioServerParameters(command=str(executable), args=[], cwd=str(base), env=env)
        async with Client(params, read_timeout_seconds=60) as client:
            caps = (await client.call_tool("capabilities", {})).structured_content
            result = (await client.call_tool("select_artifact_directory", {
                "directory": str(selected)})).structured_content
            data = (await client.call_tool("read_hex", {
                "path": "sample.bin", "file_offset": 0, "size": 4})).structured_content
            assert caps["root_selection_enabled"] and result["status"] == "selected"
            assert data["hex"] == "41 42 43 44"
            decoded = (await client.call_tool("disassemble", {
                "path": "code.bin", "file_offset": 0, "size": 1,
                "architecture": "x64"})).structured_content
            assert decoded["instructions"][0]["mnemonic"] == "ret"
            marker = ctypes.create_string_buffer(b"LIVE_MEMORY_TEST")
            memory = (await client.call_tool("read_process_memory", {
                "pid": os.getpid(), "address": hex(ctypes.addressof(marker)), "size": ctypes.sizeof(marker)})).structured_content
            assert memory["status"] == "read" and memory["complete"], memory
            assert bytes.fromhex(memory["hex"]) == marker.raw
            captured = (await client.call_tool("capture_process_dump", {
                "pid": os.getpid(), "max_megabytes": 16})).structured_content
            assert captured["status"] == "captured", captured
            dump = (await client.call_tool("inspect_binary", {
                "path": captured["dump"]["path"]})).structured_content
            assert dump["format"] == "minidump"
            print(json.dumps({"version": caps["version"], "standalone": True,
                              "python_or_uv_on_path": False, "read_hex": data["hex"],
                              "live_read": memory["status"], "live_bytes": memory["bytes_read"]}))


if __name__ == "__main__":
    asyncio.run(check(Path(sys.argv[1]).resolve(strict=True)))
