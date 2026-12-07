"""Synthetic integration fixtures; these are not real game compatibility tests."""

import json
import plistlib
import struct
import subprocess
import sys
import zipfile

import pytest
from test_analysis import EXAMPLES, make_elf, make_pe

from get_offsets import binary, native, pipeline
from get_offsets.workspace import Workspace

META = struct.pack("<II", 0xFAB11BAF, 29) + bytes(32)


@pytest.fixture
def ws(tmp_path):
    return Workspace(tmp_path)


def prepare(ws):
    (ws.root / "GameAssembly.dll").write_bytes(make_pe())
    (ws.root / "global-metadata.dat").write_bytes(META)


def simulated_decoder(ws, body=None):
    text = (EXAMPLES / "dump.cs").read_text().replace("Offset: 0x420", "Offset: 0x220").replace(
        "Offset: 0x450", "Offset: 0x250")
    script = ws.root / "simulated_decoder.py"
    script.write_text("from pathlib import Path\nimport sys\n" + (body or
                      f"Path(sys.argv[3], 'dump.cs').write_text({text!r})\n"), encoding="utf-8")
    return pipeline.Dumper((sys.executable, str(script)), script)


def make_macho(encrypted=False):
    data = bytearray(512)
    commands = 96 if encrypted else 72
    struct.pack_into("<8I", data, 0, 0xFEEDFACF, 0x100000C, 0, 2,
                     2 if encrypted else 1, commands, 0, 0)
    struct.pack_into("<II16sQQQQIIII", data, 32, 0x19, 72, b"__TEXT",
                     0x100000000, 0x300, 0, 512, 7, 5, 0, 0)
    if encrypted:
        struct.pack_into("<6I", data, 104, 0x2C, 24, 256, 256, 1, 0)
    data[256:260] = b"\xc0\x03\x5f\xd6"  # ARM64 ret
    return bytes(data)


def make_export_pe():
    data = bytearray(make_pe())
    struct.pack_into("<II", data, 0x98 + 112, 0x1100, 0x80)
    struct.pack_into("<IIHHIIIIIII", data, 0x300, 0, 0, 0, 0, 0x1160, 1, 1, 1,
                     0x1140, 0x1144, 0x1148)
    struct.pack_into("<IIH", data, 0x340, 0x1020, 0x1170, 0)
    data[0x360:0x369] = b"demo.dll\0"
    data[0x370:0x375] = b"Tick\0"
    return bytes(data)


def test_discovery_exe_and_companions(ws):
    prepare(ws)
    (ws.root / "game.exe").write_bytes(make_pe())
    (ws.root / "UnityPlayer.dll").write_bytes(b"placeholder")
    result = pipeline.discover(ws)
    assert result["executable_count"] == 1
    assert result["engine"] == "unity_il2cpp_candidate"
    assert result["pair_count"] == 1
    assert result["engine_evidence"][0]["engine"] == "unity"
    assert pipeline.discover(ws, limit=1)["truncated"]


def test_invalid_binary_does_not_abort_discovery(ws):
    (ws.root / "bad.exe").write_bytes(b"MZ broken")
    result = pipeline.discover(ws)
    assert len(result["errors"]) == 1


def test_offline_pipeline_with_simulated_decoder(ws):
    prepare(ws)
    result = pipeline.run_dump(ws, "GameAssembly.dll", "global-metadata.dat", "Demo", "build-1",
                               simulated_decoder(ws))
    assert result["status"] == "completed" and result["count"] == 4
    snapshot = result["snapshot"]["path"]
    report = pipeline.validate(ws, snapshot, "GameAssembly.dll")
    assert report["build_identity"] == "matched"
    assert [e["check"] for e in report["entries"]] == [
        "requires_object_layout", "requires_object_layout", "mapped", "mapped"]
    assert not any(e["runtime_validated"] for e in report["entries"])
    assert json.loads(ws.file(result["manifest"]).read_text())["build"] == "build-1"
    with (ws.root / "GameAssembly.dll").open("ab") as stream:
        stream.write(b"new build")
    report = pipeline.validate(ws, snapshot, "GameAssembly.dll")
    assert all(e["check"] == "build_mismatch" for e in report["entries"])


@pytest.mark.parametrize("body,status", [
    ("sys.exit(3)\n", "tool_failed"),
    ("print('no dump')\n", "missing_dump"),
    ("Path(sys.argv[3], 'dump.cs').write_text('unsupported')\n", "no_supported_entries"),
])
def test_decoder_failures(ws, body, status):
    prepare(ws)
    result = pipeline.run_dump(ws, "GameAssembly.dll", "global-metadata.dat", "Demo", "1",
                               simulated_decoder(ws, body))
    assert result["status"] == status
    assert ws.file(result["manifest"]).is_file()


def test_timeout(ws, monkeypatch):
    prepare(ws)
    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired("simulated", 1)
    monkeypatch.setattr(pipeline.subprocess, "run", timeout)
    result = pipeline.run_dump(ws, "GameAssembly.dll", "global-metadata.dat", "Demo", "1",
                               simulated_decoder(ws))
    assert result["status"] == "timeout"


def test_input_mutation_is_detected(ws):
    prepare(ws)
    body = "Path(sys.argv[1]).write_bytes(Path(sys.argv[1]).read_bytes() + b'changed')\n"
    result = pipeline.run_dump(ws, "GameAssembly.dll", "global-metadata.dat", "Demo", "1",
                               simulated_decoder(ws, body))
    assert result["status"] == "input_changed"


def test_no_decoder_or_bad_metadata(ws):
    assert pipeline.run_dump(ws, "none", "none", "Demo", "1", None)["status"] == "tool_not_configured"
    prepare(ws)
    (ws.root / "global-metadata.dat").write_bytes(bytes(40))
    result = pipeline.run_dump(ws, "GameAssembly.dll", "global-metadata.dat", "Demo", "1",
                               simulated_decoder(ws))
    assert result["status"] == "unsupported_input"


def make_apk(ws, extra=None, metadata=META, library=None):
    with zipfile.ZipFile(ws.root / "demo.apk", "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("lib/x86_64/libil2cpp.so", library or make_elf())
        if metadata is not None:
            archive.writestr("assets/bin/Data/Managed/Metadata/global-metadata.dat", metadata)
        if extra:
            archive.writestr(extra, b"bad")


def test_apk_import(ws):
    make_apk(ws)
    result = pipeline.import_apk(ws, "demo.apk", "x86_64")
    assert result["status"] == "imported"
    assert ws.file(result["binary"]["path"]).read_bytes() == make_elf()
    assert ws.file(result["metadata"]["path"]).read_bytes() == META
    assert pipeline.import_apk(ws, "demo.apk", "arm64-v8a")["status"] == "missing_artifacts"


@pytest.mark.parametrize("member", ["../escape", "/absolute", "C:/escape", "..\\escape"])
def test_apk_traversal(ws, member):
    make_apk(ws, extra=member)
    with pytest.raises(ValueError, match="Unsafe"):
        pipeline.import_apk(ws, "demo.apk", "x86_64")


def test_apk_abi_header_and_expansion_limit(ws):
    make_apk(ws, library=make_pe())
    with pytest.raises(ValueError, match="ELF"):
        pipeline.import_apk(ws, "demo.apk", "x86_64")
    assert not list((ws.root / "_get_offsets").iterdir())
    make_apk(ws, metadata=bytes(40))
    with pytest.raises(ValueError, match="metadata"):
        pipeline.import_apk(ws, "demo.apk", "x86_64")
    make_apk(ws, metadata=b"0" * 10000)
    small = Workspace(ws.root, max_bytes=2000)
    with pytest.raises(ValueError, match="expanded"):
        pipeline.import_apk(small, "demo.apk", "x86_64")


def test_apk_duplicate_and_symlink(ws):
    make_apk(ws)
    with zipfile.ZipFile(ws.root / "demo.apk", "a") as archive:
        linked = zipfile.ZipInfo("lib/arm64-v8a/libil2cpp.so")
        linked.external_attr = 0o120777 << 16
        archive.writestr(linked, b"target")
    with pytest.raises(ValueError, match="linked"):
        pipeline.import_apk(ws, "demo.apk", "arm64-v8a")


def test_macho_mapping_encryption_and_disassembly(ws):
    (ws.root / "Game").write_bytes(make_macho())
    info = binary.inspect(ws, "Game")
    assert info["format"] == "Mach-O" and not info["encrypted"]
    mapped = binary.map_address(info, "va", 0x100000100, 512)
    assert mapped["file_offset"] == 256 and mapped["executable"]
    assert binary.map_address(info, "va", 0x100000250, 512)["status"] == "not_file_backed"
    assert native.disassemble(ws, "Game", 256, 4)["instructions"][0]["mnemonic"] == "ret"
    (ws.root / "Encrypted").write_bytes(make_macho(True))
    assert binary.inspect(ws, "Encrypted")["encrypted"]


def test_ipa_import_and_encryption(ws):
    for encrypted in (False, True):
        with zipfile.ZipFile(ws.root / "demo.ipa", "w") as archive:
            archive.writestr("Payload/Demo.app/Info.plist", plistlib.dumps({
                "CFBundleExecutable": "Demo", "CFBundleIdentifier": "com.example.demo",
                "CFBundleVersion": "1"}))
            archive.writestr("Payload/Demo.app/Demo", make_macho(encrypted))
            archive.writestr("Payload/Demo.app/Data/Managed/Metadata/global-metadata.dat", META)
        result = pipeline.import_ipa(ws, "demo.ipa")
        assert result["status"] == ("encrypted_binary_unsupported" if encrypted else "imported")


def test_generic_pe_and_symbol_snapshot(ws):
    (ws.root / "demo.exe").write_bytes(make_export_pe())
    report = native.analyze_executable(ws, "demo.exe")
    assert report["status"] == "inspected" and not report["managed_clr_header"]
    result = native.extract_symbols(ws, "demo.exe", "Demo", "1")
    assert result["count"] == 1
    validation = pipeline.validate(ws, result["snapshot"]["path"], "demo.exe")
    assert validation["build_identity"] == "matched"
    assert validation["entries"][0]["check"] == "mapped"
    assert validation["entries"][0]["value"] == 0x1020


def test_pe_without_symbols_does_not_invent_dump(ws):
    (ws.root / "game.exe").write_bytes(make_pe())
    assert native.extract_symbols(ws, "game.exe", "Demo", "1")["status"] == "no_supported_symbols"


def test_string_search_and_decode(ws):
    data = b"PlayerHealth\0PlayerSpeed\0" + "PlayerName".encode("utf-16-le") + b"\0\0"
    (ws.root / "strings").write_bytes(data)
    page = native.search_strings(ws, "strings", "Player", limit=1)
    assert page["next_offset"] == 13
    assert native.search_strings(ws, "strings", "Player", start_offset=13)["matches"][0]["file_offset"] == 13
    wide = native.search_strings(ws, "strings", "PlayerName", "utf16le")
    assert len(wide["matches"]) == 1
    (ws.root / "code").write_bytes(b"\x55\x48\x89\xe5\xc3")
    report = native.disassemble(ws, "code", 0, 5, "x64")
    assert [i["mnemonic"] for i in report["instructions"]] == ["push", "mov", "ret"]
    assert report["address_kind"] == "file_offset"


def test_zero_unbacked_and_disagreeing_offsets(ws):
    (ws.root / "game.exe").write_bytes(make_pe())
    entries = [
        {"owner": "A", "name": "zero", "kind": "rva", "value": 0},
        {"owner": "A", "name": "outside", "kind": "rva", "value": 0xFFFF},
        {"owner": "A", "name": "conflict", "kind": "rva", "value": 0x1020,
         "reported_file_offset": 0x420}]
    (ws.root / "offsets.json").write_text(json.dumps({"schema_version": 1, "entries": entries}))
    report = pipeline.validate(ws, "offsets.json", "game.exe")
    assert report["build_identity"] == "not_recorded"
    assert [e["check"] for e in report["entries"]] == [
        "unresolved_zero_rva", "unmapped_address", "dump_address_disagreement"]


def test_generated_cleanup_cannot_delete_workspace(ws):
    with pytest.raises(ValueError):
        pipeline.cleanup_output(ws, ws.root)
    assert ws.root.is_dir()


@pytest.mark.parametrize("factory,model,value,offset", [
    (make_elf, "il2cppdumper_elf_va", 0x401000, 0x100),
    (make_macho, "il2cppdumper_macho_text_relative", 0x100, 0x100)])
def test_decoder_address_models(ws, factory, model, value, offset):
    (ws.root / "module").write_bytes(factory())
    snapshot = {"schema_version": 1, "build": {
        "binary": ws.evidence("module"), "adapter": "il2cpp_dumper", "address_model": model},
        "entries": [{"owner": "Demo", "name": "Tick()", "kind": "rva", "value": value,
                     "reported_file_offset": offset}]}
    (ws.root / "offsets.json").write_text(json.dumps(snapshot))
    entry = pipeline.validate(ws, "offsets.json", "module")["entries"][0]
    assert entry["check"] == "mapped"
    assert entry["mapping"]["file_offset"] == offset


def test_failed_launch_is_recorded(ws):
    prepare(ws)
    executable = ws.root / "does-not-exist.exe"
    # Use a real file for the recorded tool identity but an absent command for failure injection.
    dumper = simulated_decoder(ws)
    broken = pipeline.Dumper((str(executable),), dumper.executable)
    result = pipeline.run_dump(ws, "GameAssembly.dll", "global-metadata.dat", "Demo", "1", broken)
    assert result["status"] == "launch_failed"
    assert ws.file(result["manifest"]).is_file()


def test_malformed_build_identity_and_macho_bounds(ws):
    (ws.root / "bad.json").write_text(json.dumps({"schema_version": 1,
                                                "build": {"binary": "wrong type"}, "entries": []}))
    from get_offsets import dumps
    with pytest.raises(ValueError, match="identity"):
        dumps.load(ws, "bad.json")
    data = bytearray(make_macho())
    struct.pack_into("<I", data, 36, 0xFFFF)
    (ws.root / "broken").write_bytes(data)
    with pytest.raises(ValueError, match="command size"):
        binary.inspect(ws, "broken")
