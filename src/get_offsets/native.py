"""Generic Windows PE analysis, symbols and bounded instruction decoding."""

import json
import mmap
import re

import capstone as cs
import pefile

from . import binary
from .workspace import Workspace


def analyze_executable(ws: Workspace, name: str) -> dict:
    info = binary.inspect(ws, name)
    if info["format"] != "PE":
        return {"status": "unsupported_format", "binary": info}
    pe = pefile.PE(str(ws.file(name)), fast_load=True)
    try:
        pe.parse_data_directories(directories=[1, 14])
        imports = [item.dll.decode("utf-8", "replace")
                   for item in getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])]
        managed = (len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > 14
                   and pe.OPTIONAL_HEADER.DATA_DIRECTORY[14].VirtualAddress != 0)
        hints = []
        if any(d.lower() == "unityplayer.dll" for d in imports):
            hints.append({"engine": "unity", "evidence": "UnityPlayer.dll import",
                          "confidence": "candidate"})
        return {"status": "inspected", "binary": info, "managed_clr_header": managed,
                "imports": imports[:200], "import_count": len(imports), "engine_hints": hints,
                "entry_point_rva": pe.OPTIONAL_HEADER.AddressOfEntryPoint,
                "next_steps": ["discover_build to locate companion files",
                               "extract_pe_symbols for exported symbols and IAT locations",
                               "search_strings and disassemble for static investigation"],
                "automatic_game_object_dump": False,
                "note": "PE format does not identify an engine or reveal arbitrary object fields"}
    finally:
        pe.close()


def extract_symbols(ws: Workspace, name: str, game: str, build: str) -> dict:
    if not game.strip() or not build.strip() or max(len(game), len(build)) > 200:
        raise ValueError("game and build require labels of 1..200 characters")
    info = binary.inspect(ws, name)
    if info["format"] != "PE":
        raise ValueError("PE executable or DLL required")
    pe = pefile.PE(str(ws.file(name)), fast_load=True)
    entries, forwarded = [], []
    try:
        pe.parse_data_directories(directories=[0, 1])
        owner = info["source"]["path"]
        for symbol in getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", []):
            label = symbol.name.decode("utf-8", "replace") if symbol.name else f"ordinal_{symbol.ordinal}"
            if symbol.forwarder:
                forwarded.append({"name": label,
                                  "forwarder": symbol.forwarder.decode("utf-8", "replace")})
            elif symbol.address:
                entries.append({"owner": owner, "name": f"export:{label}#{symbol.ordinal}",
                                "kind": "rva", "value": symbol.address, "origin": "PE export table"})
        for library in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
            dll = library.dll.decode("utf-8", "replace")
            for index, symbol in enumerate(library.imports):
                label = symbol.name.decode("utf-8", "replace") if symbol.name else f"ordinal_{symbol.ordinal}"
                entries.append({"owner": owner, "name": f"iat:{dll}!{label}#{index}",
                                "kind": "rva", "value": symbol.address - pe.OPTIONAL_HEADER.ImageBase,
                                "origin": "PE IAT slot, not imported function code"})
        if len(entries) > 100000:
            raise ValueError("Symbol table exceeds the snapshot entry limit")
    finally:
        pe.close()
    if info["source"] != ws.evidence(name):
        raise ValueError("Input changed during symbol extraction")
    if not entries:
        return {"status": "no_supported_symbols", "source": info["source"],
                "forwarded_exports": forwarded[:100], "forwarded_count": len(forwarded)}
    output = ws.new_directory()
    snapshot = {"schema_version": 1,
                "build": {"game": game, "build": build, "binary": info["source"],
                          "adapter": "pe_symbols", "runtime_validated": False}, "entries": entries}
    target = output / "offsets.json"
    target.write_text(json.dumps(snapshot, indent=2), encoding="utf-8")
    return {"status": "extracted", "snapshot": ws.evidence(ws.relative(target)),
            "count": len(entries), "forwarded_exports": forwarded[:100],
            "forwarded_count": len(forwarded),
            "note": "Export and IAT locations only; internal game objects are not reconstructed"}


def search_strings(ws: Workspace, name: str, search: str, encoding: str = "ascii",
                   start_offset: int = 0, limit: int = 100) -> dict:
    if encoding not in ("ascii", "utf16le") or not 1 <= limit <= 1000 or start_offset < 0:
        raise ValueError("Choose ascii/utf16le, nonnegative start_offset and limit 1..1000")
    if not 1 <= len(search) <= 200:
        raise ValueError("Search text length must be 1..200")
    path = ws.file(name)
    results, next_offset = [], None
    pattern = rb"[\x20-\x7e]{4,}" if encoding == "ascii" else rb"(?:[\x20-\x7e]\x00){4,}"
    if path.stat().st_size:
        with path.open("rb") as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            for match in re.finditer(pattern, mm):
                if match.start() < start_offset:
                    continue
                # Bound output and avoid decoding a giant printable data segment.
                data = mm[match.start():min(match.end(), match.start() + 8192)]
                text = data.decode("ascii" if encoding == "ascii" else "utf-16-le")
                if search.casefold() not in text.casefold():
                    continue
                if len(results) == limit:
                    next_offset = match.start()
                    break
                results.append({"file_offset": match.start(), "text": text[:512],
                                "string_bytes": match.end() - match.start(),
                                "text_truncated": len(text) > 512})
    return {"source": ws.evidence(name), "encoding": encoding, "matches": results,
            "next_offset": next_offset,
            "note": "ASCII printable subset; each string search inspects its first 8192 bytes"}


def disassemble(ws: Workspace, name: str, file_offset: int, size: int = 128,
                architecture: str = "auto") -> dict:
    data = binary.read_bytes(ws, name, file_offset, size)
    info = binary.layout(ws, name)
    if architecture == "auto":
        if info.get("endian") == "big":
            raise ValueError("Automatic disassembly currently supports little-endian binaries only")
        architecture = {0x8664: "x64", 0x14C: "x86", 0xAA64: "arm64",
                        0x100000C: "arm64", 0x1000007: "x64",
                        "EM_X86_64": "x64", "EM_386": "x86", "EM_AARCH64": "arm64"}.get(
                            info.get("machine"), "unsupported")
    modes = {"x64": (cs.CS_ARCH_X86, cs.CS_MODE_64),
             "x86": (cs.CS_ARCH_X86, cs.CS_MODE_32),
             "arm64": (cs.CS_ARCH_ARM64, cs.CS_MODE_LITTLE_ENDIAN),
             "arm": (cs.CS_ARCH_ARM, cs.CS_MODE_ARM),
             "thumb": (cs.CS_ARCH_ARM, cs.CS_MODE_THUMB)}
    if architecture not in modes:
        raise ValueError("Select x86, x64, arm64, arm or thumb; auto needs a supported binary header")
    mapped = binary.locate(info, file_offset)
    address_kind = next((k for k in ("preferred_va", "link_va") if k in mapped), "file_offset")
    address = mapped[address_kind]
    engine = cs.Cs(*modes[architecture])
    code = bytes.fromhex(data["hex"])
    instructions = [{"address": i.address, "size": i.size, "bytes": bytes(i.bytes).hex(" "),
                     "mnemonic": i.mnemonic, "operands": i.op_str}
                    for i in engine.disasm(code, address)]
    return {"source": data["source"], "architecture": architecture, "address_kind": address_kind,
            "instructions": instructions, "decoded_bytes": sum(i["size"] for i in instructions),
            "requested_bytes": size,
            "note": "Caller must establish an instruction boundary; decoding does not prove code or symbol identity"}
