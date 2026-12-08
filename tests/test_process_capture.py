import json
import os
import struct
import subprocess
import sys

import pytest

from get_offsets import binary, minidumps, process_capture
from get_offsets.workspace import Workspace


def synthetic_dump(kind=9):
    data = bytearray(128)
    struct.pack_into("<IIIIIIQ", data, 0, 0x504D444D, 0xA793, 1, 32, 0, 0, 0)
    length = 32 if kind == 9 else 20
    struct.pack_into("<III", data, 32, kind, length, 48)
    if kind == 9:
        struct.pack_into("<QQQQ", data, 48, 1, 112, 0x12345000, 4)
    else:
        struct.pack_into("<IQII", data, 48, 1, 0x12345000, 4, 112)
    data[112:116] = b"ABCD"
    return data


@pytest.mark.parametrize("kind", [5, 9])
def test_minidump_address_mapping(tmp_path, kind):
    ws = Workspace(tmp_path)
    (tmp_path / "fixture.dmp").write_bytes(synthetic_dump(kind))
    info = binary.inspect(ws, "fixture.dmp")
    assert info["format"] == "minidump"
    assert binary.map_address(info, "va", 0x12345000, 128)["file_offset"] == 112
    matches = binary.scan(ws, "fixture.dmp", "41 42 43 44")["matches"]
    assert matches[0]["runtime_va"] == 0x12345000
    assert binary.read_bytes(ws, "fixture.dmp", 112, 4)["runtime_va"] == 0x12345000


def test_bad_minidump_bounds(tmp_path):
    path = tmp_path / "invalid.dmp"
    data = synthetic_dump()
    struct.pack_into("<Q", data, 72, 999999)
    path.write_bytes(data)
    with pytest.raises(ValueError, match="range"):
        minidumps.layout(path)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows process diagnostics")
def test_real_dump_of_controlled_process(tmp_path):
    env = {key: value for key, value in os.environ.items()
           if key.upper() in ("SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "TEMP", "TMP", "PATH",
                              "USERPROFILE", "LOCALAPPDATA", "APPDATA", "HOMEDRIVE", "HOMEPATH")}
    script = ("import ctypes,json,sys,os; "
              "b=ctypes.create_string_buffer(b'GET_OFFSETS_CAPTURE_FIXTURE_123456789'); "
              "print(json.dumps({'pid':os.getpid(),'address':ctypes.addressof(b)}),flush=True); sys.stdin.buffer.read(1)")
    target = subprocess.Popen([sys.executable, "-c", script], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, text=True, env=env)
    try:
        identity = json.loads(target.stdout.readline())
        address, target_pid = identity["address"], identity["pid"]
        assert any(p["pid"] == target_pid for p in process_capture.list_processes("python")["processes"])
        ws = Workspace(tmp_path)
        result = process_capture.capture(ws, target_pid, full_memory=True, max_megabytes=256)
        assert result["status"] == "captured", result
        pattern = b"GET_OFFSETS_CAPTURE_FIXTURE_123456789".hex(" ")
        matches = binary.scan(ws, result["dump"]["path"], pattern, limit=1000)["matches"]
        assert any(m.get("runtime_va") == address for m in matches), (address, matches)
        assert not result["runtime_validated"]
        ws.file(result["dump"]["path"]).unlink()  # Fixture data is not a deliverable.
        limited = process_capture.capture(ws, target_pid, full_memory=True, max_megabytes=1)
        assert limited["status"] == "size_limit_exceeded"
        assert "dump" not in limited
        assert not (ws.file(limited["manifest"]).parent / "process.dmp").exists()
        assert target.poll() is None  # Capturing/cancelling never terminates the target.
    finally:
        target.communicate("x", timeout=10)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows process diagnostics")
def test_invalid_capture_inputs(tmp_path):
    ws = Workspace(tmp_path)
    for pid in [0, -1, 2**32, os.getpid()]:
        with pytest.raises(ValueError):
            process_capture.capture(ws, pid)
