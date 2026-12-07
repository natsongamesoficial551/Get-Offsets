"""Bounded thin Mach-O headers; fat containers are reported without guessing a slice."""

import struct
from pathlib import Path

MAGICS = {b"\xcf\xfa\xed\xfe": ("<", 64), b"\xce\xfa\xed\xfe": ("<", 32),
          b"\xfe\xed\xfa\xcf": (">", 64), b"\xfe\xed\xfa\xce": (">", 32)}
FAT = {b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca", b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca"}


def layout(path: Path) -> dict:
    size = path.stat().st_size
    with path.open("rb") as stream:
        magic = stream.read(4)
        if magic in FAT:
            return {"format": "Mach-O-fat", "regions": [], "requires_slice_selection": True}
        endian, bits = MAGICS[magic]
        header_size = 32 if bits == 64 else 28
        stream.seek(0)
        header = stream.read(header_size)
        if len(header) != header_size:
            raise ValueError("Truncated Mach-O header")
        _, cpu, subtype, filetype, count, command_bytes, _flags = struct.unpack(
            endian + "7I", header[:28])
        if count > 10000 or header_size + command_bytes > size:
            raise ValueError("Invalid Mach-O load command bounds")
        cursor, regions, encrypted = header_size, [], False
        for _ in range(count):
            stream.seek(cursor)
            raw = stream.read(8)
            if len(raw) != 8:
                raise ValueError("Truncated Mach-O load command")
            command, length = struct.unpack(endian + "II", raw)
            if length < 8 or cursor + length > header_size + command_bytes:
                raise ValueError("Invalid Mach-O load command size")
            if command in (1, 0x19):
                segment_size = 72 if command == 0x19 else 56
                if length < segment_size:
                    raise ValueError("Truncated Mach-O segment")
                stream.seek(cursor + 8)
                raw = stream.read(segment_size - 8)
                fmt = endian + ("16sQQQQIIII" if command == 0x19 else "16sIIIIIIII")
                name, va, memory, offset, file_bytes, _maxprot, initprot, _nsects, _segflags = struct.unpack(fmt, raw)
                if offset + file_bytes > size:
                    raise ValueError("Mach-O segment extends past the file")
                regions.append({"name": name.rstrip(b"\0").decode("ascii", "replace"),
                                "va": va, "memory_size": memory, "file_offset": offset,
                                "file_size": file_bytes, "executable": bool(initprot & 4)})
            elif command in (0x21, 0x2C):
                if length < (24 if command == 0x2C else 20):
                    raise ValueError("Truncated Mach-O encryption command")
                _cryptoff, _cryptsize, cryptid = struct.unpack(endian + "III", stream.read(12))
                encrypted = encrypted or cryptid != 0
            cursor += length
        text = next((r for r in regions if r["name"] == "__TEXT"), None)
        return {"format": "Mach-O", "bits": bits, "machine": cpu, "cpu_subtype": subtype,
                "file_type": filetype, "endian": "little" if endian == "<" else "big",
                "encrypted": encrypted, "preferred_base": text["va"] if text else None,
                "regions": regions}
