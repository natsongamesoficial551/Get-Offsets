"""Bounded parsing of MemoryList/Memory64List streams in Windows minidumps."""

import struct
from pathlib import Path


def layout(path: Path) -> dict:
    size = path.stat().st_size
    regions = []
    with path.open("rb") as stream:
        def read(offset, count):
            if offset < 0 or count < 0 or offset + count > size:
                raise ValueError("Minidump stream extends past the file")
            stream.seek(offset)
            data = stream.read(count)
            if len(data) != count:
                raise ValueError("Truncated minidump")
            return data
        magic, _version, count, directory, _checksum, _timestamp, flags = struct.unpack(
            "<IIIIIIQ", read(0, 32))
        if magic != 0x504D444D or count > 10000:
            raise ValueError("Invalid minidump header")
        entries = [struct.unpack("<III", read(directory + i * 12, 12)) for i in range(count)]
        memory = [entry for entry in entries if entry[0] == 9]
        if not memory:
            memory = [entry for entry in entries if entry[0] == 5]
        for kind, length, offset in memory:
            if offset + length > size:
                raise ValueError("Minidump stream extends past the file")
            if kind == 9:
                n, data_offset = struct.unpack("<QQ", read(offset, 16))
                header, stride = 16, 16
            else:
                n = struct.unpack("<I", read(offset, 4))[0]
                header, stride = 4, 16
            if n > 100000 or header + n * stride > length:
                raise ValueError("Invalid minidump memory descriptor count")
            for index in range(n):
                raw = read(offset + header + index * stride, stride)
                if kind == 9:
                    va, byte_count = struct.unpack("<QQ", raw)
                    file_offset = data_offset
                    data_offset += byte_count
                else:
                    va, byte_count, file_offset = struct.unpack("<QII", raw)
                if va + byte_count > 2**64 or file_offset + byte_count > size:
                    raise ValueError("Invalid minidump memory range")
                regions.append({"name": f"memory_{len(regions)}", "file_offset": file_offset,
                                "file_size": byte_count, "va": va, "memory_size": byte_count,
                                "executable": None})
    return {"format": "minidump", "flags": flags, "regions": regions,
            "address_space": "captured_process_va", "runtime_validated": False,
            "note": "Only ranges present in this snapshot are mapped; executable protection is unknown"}
