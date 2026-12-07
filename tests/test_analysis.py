import json
import struct
from pathlib import Path

import pytest

from get_offsets import binary, dumps
from get_offsets.workspace import Workspace

EXAMPLES = Path(__file__).parents[1] / "examples" / "artifacts"


@pytest.fixture
def ws(tmp_path):
    return Workspace(tmp_path)


def make_pe() -> bytes:
    data = bytearray(0x400)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, 0x84, 0x8664, 1, 0, 0, 0, 0xF0, 0x22)
    opt = 0x98
    struct.pack_into("<H", data, opt, 0x20B)
    struct.pack_into("<Q", data, opt + 24, 0x140000000)
    struct.pack_into("<II", data, opt + 32, 0x1000, 0x200)
    struct.pack_into("<II", data, opt + 56, 0x2000, 0x200)
    struct.pack_into("<I", data, opt + 108, 16)
    section = opt + 0xF0
    struct.pack_into("<8sIIIIIIHHI", data, section, b".text\0\0\0", 0x200, 0x1000,
                     0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    data[0x220:0x224] = b"\x48\x8b\xff\x90"
    return bytes(data)


def make_elf() -> bytes:
    data = bytearray(0x104)
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    struct.pack_into("<16sHHIQQQIHHHHHH", data, 0, ident, 2, 62, 1, 0x401000,
                     64, 0, 0, 64, 56, 1, 64, 0, 0)
    struct.pack_into("<IIQQQQQQ", data, 64, 1, 5, 0x100, 0x401000,
                     0x401000, 4, 8, 0x1000)
    data[0x100:] = b"\x48\x8b\xff\x90"
    return bytes(data)


@pytest.mark.parametrize("factory,fmt,key,value", [
    (make_pe, "PE", "rva", 0x1020), (make_elf, "ELF", "link_va", 0x401000)])
def test_binary_layout(ws, factory, fmt, key, value):
    (ws.root / "module").write_bytes(factory())
    result = binary.scan(ws, "module", "48 8B ?? 90")
    assert result["unique"]
    assert result["matches"][0][key] == value
    assert binary.inspect(ws, "module")["format"] == fmt
    assert len(result["source"]["sha256"]) == 64


def test_overlap_wildcard_newline_and_limit(ws):
    (ws.root / "raw").write_bytes(b"AAA\nA")
    result = binary.scan(ws, "raw", "41 41", 1)
    assert result["truncated"] and not result["unique"]
    assert [m["file_offset"] for m in binary.scan(ws, "raw", "41 41")["matches"]] == [0, 1]
    assert binary.scan(ws, "raw", "41 ?? 41")["matches"] == [
        {"file_offset": 0}, {"file_offset": 2}]


@pytest.mark.parametrize("pattern", ["", "?? ??", "GG", "4?", "41|42", "A", "41 " * 257])
def test_invalid_pattern(pattern):
    with pytest.raises(ValueError):
        binary.compile_pattern(pattern)


def test_empty_and_invalid_ranges(ws):
    (ws.root / "empty").touch()
    assert binary.scan(ws, "empty", "41")["matches"] == []
    for offset, size in [(-1, 1), (0, 0), (0, 4097), (0, 1)]:
        with pytest.raises(ValueError):
            binary.read_bytes(ws, "empty", offset, size)


def test_negative_rel32(ws):
    (ws.root / "disp").write_bytes(struct.pack("<i", -16))
    assert binary.resolve_rel32(ws, "disp", 0, 0x1020)["target_address"] == 0x1010
    with pytest.raises(ValueError):
        binary.resolve_rel32(ws, "disp", 0, 0)


def test_root_escape_and_size(ws):
    outside = ws.root.parent / "outside.bin"
    outside.write_bytes(b"x")
    with pytest.raises(ValueError):
        ws.file("../outside.bin")
    with pytest.raises(ValueError):
        ws.file(str(outside))
    (ws.root / "big").write_bytes(b"abcd")
    with pytest.raises(ValueError):
        Workspace(ws.root, max_bytes=3).file("big")


def test_symlink_escape(ws):
    outside = ws.root.parent / "outside-link.bin"
    outside.write_bytes(b"x")
    try:
        (ws.root / "link").symlink_to(outside)
    except OSError:
        pytest.skip("Symlink creation requires OS permission")
    with pytest.raises(ValueError):
        ws.file("link")


def test_il2cpp_overloads_and_diff():
    ws = Workspace(EXAMPLES)
    snapshot = dumps.load(ws, "dump.cs")
    assert snapshot["count"] == 4
    assert snapshot["entries"][0]["value"] == 24
    assert snapshot["entries"][0]["line"] == 6
    methods = dumps.query(ws, "dump.cs", "tick")
    assert methods["total"] == 2
    assert methods["entries"][0]["name"] != methods["entries"][1]["name"]
    page = dumps.query(ws, "dump.cs", limit=1)
    assert page["next_start"] == 1
    result = dumps.compare(ws, "dump.cs", "build-v2.json")
    assert result["total"] == 4
    assert all(e["status"] == "changed" for e in result["changes"])
    assert dumps.compare(ws, "dump.cs", "dump.cs")["total"] == 0


@pytest.mark.parametrize("entry", [
    {"owner": "A", "name": "x", "kind": "rva", "value": True},
    {"owner": "A", "name": "x", "kind": "rva", "value": -1},
    {"owner": "A", "name": "x", "kind": "rva", "value": 2**64},
    {"owner": "A", "name": "x", "kind": "mystery", "value": 0},
    {"owner": "", "name": "x", "kind": "rva", "value": 0},
])
def test_bad_snapshot_values(entry):
    with pytest.raises(ValueError):
        dumps.validate_entries([entry])


def test_duplicate_and_unsupported(ws):
    entry = {"owner": "A", "name": "x", "kind": "rva", "value": 1}
    with pytest.raises(ValueError, match="duplicate"):
        dumps.validate_entries([entry, entry])
    (ws.root / "unknown.cs").write_text("not a supported dump")
    assert dumps.query(ws, "unknown.cs")["status"] == "no_supported_entries"
    (ws.root / "bad.json").write_text(json.dumps({"schema_version": 2, "entries": []}))
    with pytest.raises(ValueError):
        dumps.load(ws, "bad.json")


def test_namespace_is_not_inherited_and_added_removed(ws):
    text = """// Namespace: A
public class One {
public int x; // 0x10
}
// Namespace:
public class Two {
public int y; // 0x20
}
"""
    entries = dumps.parse_cs(text)
    assert [e["owner"] for e in entries] == ["A.One", "Two"]
    for name, values in [("a.json", entries[:1]), ("b.json", entries[1:])]:
        (ws.root / name).write_text(json.dumps({"schema_version": 1, "entries": values}))
    assert {e["status"] for e in dumps.compare(ws, "a.json", "b.json")["changes"]} == {
        "added", "removed"}
