"""Inspect bounded SWF containers and locate ABC blocks without inventing object offsets."""

import struct
import zlib

from .workspace import Workspace


def inspect(ws: Workspace, name: str) -> dict:
    path = ws.file(name)
    if path.stat().st_size > 32 * 1024 * 1024:
        raise ValueError("SWF input limit is 32 MiB")
    raw = path.read_bytes()
    if len(raw) < 8 or raw[:3] not in (b"FWS", b"CWS", b"ZWS"):
        raise ValueError("Not a recognized SWF header")
    declared = struct.unpack_from("<I", raw, 4)[0]
    if not 12 <= declared <= 64 * 1024 * 1024:
        raise ValueError("Invalid or oversized uncompressed SWF length")
    if raw[:3] == b"ZWS":
        return {"status": "unsupported_compression", "compression": "LZMA", "source": ws.evidence(name)}
    if raw[:3] == b"CWS":
        decoder = zlib.decompressobj()
        try:
            body = decoder.decompress(raw[8:], declared - 8 + 1)
        except zlib.error as exc:
            raise ValueError("Invalid compressed SWF payload") from exc
        if not decoder.eof or decoder.unused_data or len(body) != declared - 8:
            raise ValueError("SWF compressed length does not match its declaration")
    else:
        body = raw[8:]
        if len(raw) != declared:
            raise ValueError("SWF length does not match its declaration")
    rect_bits = body[0] >> 3
    cursor = (5 + 4 * rect_bits + 7) // 8 + 4
    if cursor > len(body):
        raise ValueError("Truncated SWF frame header")
    abc, tags, ended = [], 0, False
    while cursor < len(body):
        if cursor + 2 > len(body):
            raise ValueError("Truncated SWF tag")
        code = struct.unpack_from("<H", body, cursor)[0]
        cursor += 2
        kind, length = code >> 6, code & 63
        if length == 63:
            if cursor + 4 > len(body):
                raise ValueError("Truncated SWF long tag")
            length = struct.unpack_from("<I", body, cursor)[0]
            cursor += 4
        end = cursor + length
        if end > len(body) or tags >= 100000:
            raise ValueError("Invalid SWF tag bounds or count")
        tags += 1
        if kind == 82:
            if length < 9:
                raise ValueError("Truncated DoABC tag")
            terminator = body.find(b"\0", cursor + 4, end)
            if terminator < 0 or terminator + 5 > end:
                raise ValueError("Invalid DoABC name or header")
            minor, major = struct.unpack_from("<HH", body, terminator + 1)
            abc.append({"name": body[cursor + 4:terminator].decode("utf-8", "replace")[:300],
                        "abc_uncompressed_offset": terminator + 1 + 8,
                        "abc_size": end - terminator - 1, "major": major, "minor": minor})
        cursor = end
        if kind == 0:
            ended = True
            break
    return {"status": "inspected", "source": ws.evidence(name), "swf_version": raw[3],
            "compression": "zlib" if raw[:3] == b"CWS" else "none", "tag_count": tags,
            "end_tag_present": ended, "abc_block_count": len(abc), "abc_blocks": abc[:100],
            "note": "ABC positions are in the decompressed SWF, not process addresses or object field offsets"}
