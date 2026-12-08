import os
import subprocess
import sys

import pytest

from get_offsets.process_capture import parse_address, read_memory


@pytest.mark.parametrize("value,expected", [(1234, 1234), ("1234", 1234), ("0x1234", 0x1234),
                                            ("0Xabcd", 0xABCD), ("  000123  ", 123)])
def test_address_formats(value, expected):
    assert parse_address(value, 1) == expected


@pytest.mark.parametrize("address,size", [(True, 1), (-1, 1), (2**64, 1), (2**64 - 1, 2),
                                          (1.5, 1), ("not-an-address", 1), (0, 0),
                                          (0, 4097), (0, True)])
def test_invalid_ranges(address, size):
    with pytest.raises(ValueError):
        parse_address(address, size)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows live process read")
def test_live_changes_and_unreadable_range():
    import json
    script = '''
import ctypes, json, os, sys, mmap
from ctypes import wintypes
kernel = ctypes.WinDLL("kernel32", use_last_error=True)
kernel.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
kernel.VirtualAlloc.restype = ctypes.c_void_p
kernel.VirtualProtect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
page = mmap.PAGESIZE
region = kernel.VirtualAlloc(None, 2 * page, 0x3000, 4)
assert region
old = wintypes.DWORD()
assert kernel.VirtualProtect(region + page, page, 1, ctypes.byref(old))
ctypes.memmove(region + page - 8, b"EDGECASE", 8)
buffer = ctypes.create_string_buffer(b"ABCDEFGH")
print(json.dumps({"pid": os.getpid(), "address": ctypes.addressof(buffer), "boundary": region + page - 8}), flush=True)
for line in sys.stdin:
    if line.strip() != "change":
        break
    buffer.raw = b"12345678\\0"
    print("changed", flush=True)
'''
    env = {key: value for key, value in os.environ.items()
           if key.upper() in ("SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "TEMP", "TMP", "PATH",
                              "USERPROFILE", "LOCALAPPDATA", "APPDATA", "HOMEDRIVE", "HOMEPATH")}
    target = subprocess.Popen([sys.executable, "-c", script], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, text=True, env=env)
    try:
        identity = json.loads(target.stdout.readline())
        pid, address = identity["pid"], identity["address"]
        first = read_memory(pid, hex(address), 8)
        assert first["status"] == "read" and first["complete"]
        assert bytes.fromhex(first["hex"]) == b"ABCDEFGH"
        target.stdin.write("change\n")
        target.stdin.flush()
        assert target.stdout.readline().strip() == "changed"
        second = read_memory(pid, address, 8)
        assert bytes.fromhex(second["hex"]) == b"12345678"
        inaccessible = read_memory(pid, 0, 8)
        assert inaccessible["status"] == "read_failed" and inaccessible["bytes_read"] == 0
        assert inaccessible["hex"] == "" and not inaccessible["complete"]
        partial = read_memory(pid, identity["boundary"], 16)
        assert partial["status"] in ("read_failed", "partial_read")
        assert bytes.fromhex(partial["hex"]) in (b"", b"EDGECASE")
        assert not partial["complete"]
        assert not second["layout_semantics_validated"]
        assert target.poll() is None
    finally:
        target.communicate("exit\n", timeout=10)
