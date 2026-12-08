import struct
import zlib

import pytest

from get_offsets import swf
from get_offsets.workspace import Workspace


@pytest.mark.parametrize("compressed", [False, True])
def test_abc_locations(tmp_path, compressed):
    abc = struct.pack("<I", 0) + b"demo\0" + struct.pack("<HH", 16, 46)
    body = b"\x08\x00" + bytes(4) + struct.pack("<H", (82 << 6) | len(abc)) + abc + b"\0\0"
    raw = (b"CWS" if compressed else b"FWS") + b"\x0a" + struct.pack("<I", len(body) + 8)
    (tmp_path / "game.swf").write_bytes(raw + (zlib.compress(body) if compressed else body))
    result = swf.inspect(Workspace(tmp_path), "game.swf")
    assert result["status"] == "inspected" and result["abc_block_count"] == 1
    assert result["abc_blocks"][0]["major"] == 46
    assert result["abc_blocks"][0]["abc_uncompressed_offset"] == 25


def test_invalid_swf(tmp_path):
    (tmp_path / "bad.swf").write_bytes(b"CWS\x0a" + struct.pack("<I", 100) + zlib.compress(b"small"))
    with pytest.raises(ValueError):
        swf.inspect(Workspace(tmp_path), "bad.swf")
