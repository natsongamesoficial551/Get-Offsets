"""File layout and signatures. File offsets, RVAs and VAs are distinct."""

import mmap
import re

import pefile
from elftools.elf.elffile import ELFFile

from . import macho, minidumps
from .workspace import Workspace


def layout(ws: Workspace, name: str) -> dict:
    path = ws.file(name)
    with path.open("rb") as stream:
        magic = stream.read(4)
    if magic == b"MDMP":
        return minidumps.layout(path)
    if magic in macho.MAGICS or magic in macho.FAT:
        return macho.layout(path)
    if magic[:2] == b"MZ":
        pe = pefile.PE(str(path), fast_load=True)
        try:
            regions = [{"name": s.Name.rstrip(b"\0").decode("ascii", "replace"),
                        "file_offset": s.PointerToRawData, "file_size": s.SizeOfRawData,
                        "rva": s.VirtualAddress, "memory_size": s.Misc_VirtualSize}
                       for s in pe.sections]
            for region, section in zip(regions, pe.sections):
                region["executable"] = bool(section.Characteristics & 0x20000000)
            return {"format": "PE", "bits": 64 if pe.PE_TYPE == 0x20B else 32,
                    "machine": pe.FILE_HEADER.Machine,
                    "preferred_base": pe.OPTIONAL_HEADER.ImageBase,
                    "header_size": pe.OPTIONAL_HEADER.SizeOfHeaders, "regions": regions}
        finally:
            pe.close()
    if magic == b"\x7fELF":
        with path.open("rb") as stream:
            elf = ELFFile(stream)
            regions = [{"name": f"LOAD_{i}", "file_offset": s["p_offset"],
                        "file_size": s["p_filesz"], "va": s["p_vaddr"],
                        "memory_size": s["p_memsz"]}
                       for i, s in enumerate(elf.iter_segments()) if s["p_type"] == "PT_LOAD"]
            for region, segment in zip(regions, [s for s in elf.iter_segments()
                                                 if s["p_type"] == "PT_LOAD"]):
                region["executable"] = bool(segment["p_flags"] & 1)
            return {"format": "ELF", "bits": elf.elfclass,
                    "machine": elf["e_machine"], "elf_type": elf["e_type"],
                    "endian": "little" if elf.little_endian else "big",
                    "regions": regions}
    return {"format": "raw", "regions": []}


def map_address(info: dict, kind: str, value: int, file_size: int) -> dict:
    """Map an address only when it has file-backed bytes; never synthesize BSS bytes."""
    if type(value) is not int or not 0 <= value < 2**64:
        raise ValueError("Address must be an unsigned 64-bit integer")
    if kind == "file_offset":
        if value >= file_size:
            return {"status": "outside_file"}
        result = {"status": "mapped", **locate(info, value)}
        candidates = [r for r in info["regions"]
                      if r["file_offset"] <= value < r["file_offset"] + r["file_size"]]
    elif kind in ("rva", "va"):
        if info["format"] not in ("PE", "ELF", "Mach-O", "minidump") or (
                kind == "rva" and info["format"] != "PE"):
            return {"status": "unsupported_address_space"}
        if info["format"] == "PE":
            address = value - info["preferred_base"] if kind == "va" else value
            address_key = "rva"
            if 0 <= address < min(info["header_size"], file_size):
                return {"status": "mapped", **locate(info, address), "executable": False}
        else:
            address, address_key = value, "va"
        memory = [r for r in info["regions"]
                  if 0 <= address - r[address_key] < max(r["memory_size"], r["file_size"])]
        candidates = [r for r in memory if address - r[address_key] < r["file_size"]]
        if not candidates:
            return {"status": "not_file_backed" if memory else "unmapped_address"}
        if len(candidates) > 1:
            return {"status": "ambiguous_mapping"}
        offset = candidates[0]["file_offset"] + address - candidates[0][address_key]
        if not 0 <= offset < file_size:
            return {"status": "outside_file"}
        result = {"status": "mapped", **locate(info, offset)}
    else:
        return {"status": "requires_object_layout" if kind == "field_offset"
                else "unsupported_address_space"}
    if len(candidates) > 1:
        return {"status": "ambiguous_mapping"}
    result["executable"] = (None if info["format"] == "minidump"
                            else bool(candidates and candidates[0].get("executable")))
    return result


def locate(info: dict, offset: int) -> dict:
    out = {"file_offset": offset}
    if info["format"] == "PE" and offset < info["header_size"]:
        out.update(rva=offset, preferred_va=info["preferred_base"] + offset)
        return out
    for region in info["regions"]:
        delta = offset - region["file_offset"]
        if 0 <= delta < region["file_size"]:
            out["region"] = region["name"]
            if "rva" in region:
                out.update(rva=region["rva"] + delta,
                           preferred_va=info["preferred_base"] + region["rva"] + delta)
            else:
                key = "runtime_va" if info["format"] == "minidump" else "link_va"
                out[key] = region["va"] + delta
            break
    return out


def inspect(ws: Workspace, name: str) -> dict:
    info = layout(ws, name)
    if info["format"] == "minidump":
        info["region_count"] = len(info["regions"])
        info["regions_truncated"] = len(info["regions"]) > 100
        info["regions"] = info["regions"][:100]
    return {"source": ws.evidence(name), **info}


def compile_pattern(pattern: str) -> re.Pattern:
    tokens = pattern.split()
    if not 1 <= len(tokens) <= 256:
        raise ValueError("Use 1..256 space-separated bytes or ?? wildcards")
    if not all(re.fullmatch(r"[0-9a-fA-F]{2}|\?\?|\?", t) for t in tokens):
        raise ValueError("Invalid AOB token; example: 48 8B ?? 90")
    if all(t in ("?", "??") for t in tokens):
        raise ValueError("Pattern needs at least one fixed byte")
    body = b"".join(b"." if t in ("?", "??") else re.escape(bytes([int(t, 16)]))
                    for t in tokens)
    return re.compile(b"(?=(" + body + b"))", re.DOTALL)


def scan(ws: Workspace, name: str, pattern: str, limit: int = 100) -> dict:
    if not 1 <= limit <= 1000:
        raise ValueError("limit must be 1..1000")
    regex = compile_pattern(pattern)
    info = layout(ws, name)
    matches = []
    truncated = False
    path = ws.file(name)
    if path.stat().st_size:
        with path.open("rb") as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            for match in regex.finditer(mm):
                if len(matches) == limit:
                    truncated = True
                    break
                matches.append(locate(info, match.start()))
    return {"source": ws.evidence(name), "pattern": pattern, "matches": matches,
            "truncated": truncated, "layout": "file", "unique": len(matches) == 1 and not truncated}


def read_bytes(ws: Workspace, name: str, offset: int, size: int = 64) -> dict:
    path = ws.file(name)
    if offset < 0 or not 1 <= size <= 4096 or offset + size > path.stat().st_size:
        raise ValueError("Range must be inside the file; size must be 1..4096")
    with path.open("rb") as stream:
        stream.seek(offset)
        data = stream.read(size)
    return {"source": ws.evidence(name), **locate(layout(ws, name), offset), "hex": data.hex(" ")}


def resolve_rel32(ws: Workspace, name: str, displacement_file_offset: int,
                  next_instruction_address: int) -> dict:
    """Caller provides the address of the next instruction, not its file offset."""
    if next_instruction_address < 0:
        raise ValueError("Address cannot be negative")
    result = read_bytes(ws, name, displacement_file_offset, 4)
    displacement = int.from_bytes(bytes.fromhex(result["hex"]), "little", signed=True)
    target = next_instruction_address + displacement
    if target < 0 or target >= 2**64:
        raise ValueError("Target is outside unsigned 64-bit address space")
    return {"source": result["source"], "displacement": displacement,
            "target_address": target, "next_instruction_address": next_instruction_address,
            "address_space": "same as next_instruction_address"}
