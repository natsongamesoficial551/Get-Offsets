"""Build discovery, bounded APK import and configured offline IL2CPP extraction."""

import json
import os
import plistlib
import re
import shutil
import stat
import struct
import subprocess
import tempfile
import zipfile
from dataclasses import dataclass
from itertools import islice, product
from pathlib import Path, PurePosixPath

import pefile
from elftools.common.exceptions import ELFError

from . import binary, dumps
from .workspace import Workspace

ABI = {"arm64-v8a": "EM_AARCH64", "armeabi-v7a": "EM_ARM",
       "x86": "EM_386", "x86_64": "EM_X86_64"}


def metadata_info(ws: Workspace, name: str) -> dict:
    path = ws.file(name)
    with path.open("rb") as stream:
        header = stream.read(8)
    if len(header) != 8:
        return {"source": ws.evidence(name), "status": "invalid_header"}
    magic, version = struct.unpack("<II", header)
    return {"source": ws.evidence(name), "status": "recognized" if magic == 0xFAB11BAF
            else "unrecognized_magic", "metadata_version": version,
            "note": "Header recognition alone does not establish parser compatibility or integrity"}


def discover(ws: Workspace, directory: str = ".", limit: int = 5000) -> dict:
    if not 1 <= limit <= 10000:
        raise ValueError("limit must be 1..10000")
    base = ws.directory(directory)
    binaries, metadata, dumps_found, packages, errors = [], [], [], [], []
    executables, engine_evidence = [], []
    visited, truncated = 0, False
    # Do not follow directory links or generated runs. Bound the traversal itself, not only results.
    for parent, dirs, files in os.walk(base, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in (".git", ".venv", "_get_offsets")
                         and not (Path(parent) / d).is_symlink())
        visited += 1
        if visited > limit:
            truncated = True
            break
        for filename in sorted(files):
            visited += 1
            if visited > limit:
                truncated = True
                break
            path = Path(parent) / filename
            name = ws.relative(path) if not path.is_symlink() else None
            if name is None:
                continue
            lower = filename.lower()
            try:
                if lower in ("gameassembly.dll", "libil2cpp.so") or lower.endswith("assembly.dll"):
                    binaries.append(binary.inspect(ws, name))
                elif lower.endswith(".exe"):
                    executables.append(binary.inspect(ws, name))
                elif lower == "global-metadata.dat":
                    metadata.append(metadata_info(ws, name))
                elif lower == "dump.cs":
                    dumps_found.append(ws.evidence(name))
                elif lower.endswith((".apk", ".apks", ".xapk", ".ipa")):
                    packages.append(ws.evidence(name))
                if lower == "unityplayer.dll":
                    engine_evidence.append({"engine": "unity", "path": name})
                elif lower == "assembly-csharp.dll":
                    engine_evidence.append({"engine": "unity_mono_candidate", "path": name})
                elif lower.endswith((".pak", ".utoc", ".ucas")):
                    engine_evidence.append({"engine": "unreal_candidate", "path": name})
                elif lower.endswith(".pck"):
                    engine_evidence.append({"engine": "godot_candidate", "path": name})
                elif lower.endswith(".swf"):
                    engine_evidence.append({"engine": "flash_air_candidate", "path": name,
                                            "next_tool": "inspect_swf"})
            except (OSError, ValueError, pefile.PEFormatError, ELFError) as exc:
                errors.append({"path": name, "error": str(exc)[:300]})
        if truncated:
            break
    recognized = [m for m in metadata if m["status"] == "recognized"]
    pair_count = len(binaries) * len(recognized)
    pairs = [{"binary": b["source"]["path"], "metadata": m["source"]["path"],
              "status": "candidate_pair_same_build_not_proven"}
             for b, m in islice(product(binaries, recognized), 100)]
    return {"directory": ws.relative(base), "engine": "unity_il2cpp_candidate" if pairs
            else "unknown", "binaries": binaries[:100], "binary_count": len(binaries),
            "executables": executables[:100], "executable_count": len(executables),
            "engine_evidence": engine_evidence[:100],
            "metadata": metadata[:100], "dumps": dumps_found[:100],
            "packages": packages, "candidate_pairs": pairs, "pair_count": pair_count,
            "truncated": truncated, "errors": errors,
            "next_step": "run_il2cpp_dump with an explicitly selected pair" if pairs
            else "analyze_executable for Windows EXE, import_apk/import_ipa for mobile packages"}


def apk_members(archive: zipfile.ZipFile) -> tuple[list, list]:
    infos = safe_members(archive)
    libraries, metadata = [], []
    for info in infos:
        name = info.filename
        if re.fullmatch(r"lib/(arm64-v8a|armeabi-v7a|x86|x86_64)/libil2cpp\.so", name):
            libraries.append(info)
        elif name == "assets/bin/Data/Managed/Metadata/global-metadata.dat":
            metadata.append(info)
    return libraries, metadata


def safe_members(archive: zipfile.ZipFile) -> list:
    infos = archive.infolist()
    if len(infos) > 20000:
        raise ValueError("Archive has more than 20000 entries")
    seen = set()
    for info in infos:
        name = info.filename
        path = PurePosixPath(name)
        if (name in seen or path.is_absolute() or ".." in path.parts
                or "\\" in name or ":" in name or "\0" in name):
            raise ValueError("Unsafe or duplicate archive member")
        seen.add(name)
    return infos


def unpack_selected(ws: Workspace, archive: zipfile.ZipFile, selected: list) -> Path:
    if sum(i.file_size for i in selected) > ws.max_bytes:
        raise ValueError("Selected expanded artifacts exceed workspace file limit")
    if len({PurePosixPath(i.filename).name.casefold() for i in selected}) != len(selected):
        raise ValueError("Output artifact names collide")
    for info in selected:
        if (info.flag_bits & 1 or stat.S_ISLNK(info.external_attr >> 16)
                or info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)):
            raise ValueError("Unsupported encrypted, linked or compressed member")
    output = ws.new_directory()
    try:
        for info in selected:
            target = output / PurePosixPath(info.filename).name
            count = 0
            with archive.open(info) as src, target.open("xb") as dst:
                while chunk := src.read(1024 * 1024):
                    count += len(chunk)
                    if count > min(info.file_size, ws.max_bytes):
                        raise ValueError("Expanded artifact exceeds its limit")
                    dst.write(chunk)
        return output
    except BaseException:
        cleanup_output(ws, output)
        raise


def cleanup_output(ws: Workspace, output: Path) -> None:
    # Only freshly created UUID output directories are passed here.
    resolved = output.resolve()
    if (output.is_symlink() or not resolved.is_relative_to(ws.root)
            or resolved.parent != (ws.root / "_get_offsets").resolve()
            or not re.fullmatch(r"[0-9a-f]{32}", resolved.name)):
        raise ValueError("Refusing cleanup outside a generated result directory")
    shutil.rmtree(resolved)


def import_apk(ws: Workspace, name: str, abi: str) -> dict:
    if abi not in ABI:
        raise ValueError(f"Select one ABI explicitly: {', '.join(ABI)}")
    source = ws.evidence(name)
    with zipfile.ZipFile(ws.file(name)) as archive:
        libraries, metadata = apk_members(archive)
        selected = [i for i in libraries if i.filename == f"lib/{abi}/libil2cpp.so"] + metadata
        if len(selected) != 2:
            return {"status": "missing_artifacts", "source": source,
                    "available_abis": [i.filename.split("/")[1] for i in libraries],
                    "metadata_present": bool(metadata),
                    "reason": "APK must contain both selected ABI and metadata; split packages need both files"}
        output = unpack_selected(ws, archive, selected)
        try:
            native = ws.relative(output / "libil2cpp.so")
            meta = ws.relative(output / "global-metadata.dat")
            info = binary.inspect(ws, native)
            header = metadata_info(ws, meta)
            if info["format"] != "ELF" or info["machine"] != ABI[abi]:
                raise ValueError("ELF architecture does not match selected APK ABI")
            if header["status"] != "recognized":
                raise ValueError("IL2CPP metadata header was not recognized")
            manifest = {"schema_version": 1, "source_package": source, "abi": abi,
                        "binary": info["source"], "metadata": header["source"]}
            (output / "acquisition.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
            return {"status": "imported", "directory": ws.relative(output), **manifest}
        except BaseException:
            cleanup_output(ws, output)
            raise


def import_ipa(ws: Workspace, name: str, app_directory: str = "") -> dict:
    source = ws.evidence(name)
    with zipfile.ZipFile(ws.file(name)) as archive:
        infos = safe_members(archive)
        by_name = {i.filename: i for i in infos}
        apps = sorted({i.filename.rsplit("/", 1)[0] for i in infos
                       if re.fullmatch(r"Payload/[^/]+\.app/Info\.plist", i.filename)})
        if not app_directory and len(apps) == 1:
            app_directory = apps[0]
        if app_directory not in apps:
            return {"status": "select_app_directory", "apps": apps, "source": source}
        plist = by_name[app_directory + "/Info.plist"]
        if plist.file_size > 1024 * 1024:
            raise ValueError("Info.plist exceeds 1 MiB")
        contents = plistlib.loads(archive.read(plist))
        executable = contents.get("CFBundleExecutable")
        if not isinstance(executable, str) or not re.fullmatch(r"[^/\\:\x00]{1,255}", executable):
            raise ValueError("Invalid CFBundleExecutable")
        candidates = [app_directory + "/Frameworks/UnityFramework.framework/UnityFramework",
                      app_directory + "/" + executable]
        native_member = next((by_name[p] for p in candidates if p in by_name), None)
        meta_members = [i for i in infos if i.filename.startswith(app_directory + "/")
                        and i.filename.endswith("/Data/Managed/Metadata/global-metadata.dat")]
        if native_member is None or len(meta_members) != 1:
            return {"status": "missing_or_ambiguous_artifacts", "source": source,
                    "metadata_count": len(meta_members), "native_present": native_member is not None}
        output = unpack_selected(ws, archive, [native_member, meta_members[0]])
        try:
            native_path = ws.relative(output / PurePosixPath(native_member.filename).name)
            metadata_path = ws.relative(output / "global-metadata.dat")
            info = binary.inspect(ws, native_path)
            header = metadata_info(ws, metadata_path)
            if info["format"] != "Mach-O":
                raise ValueError("IPA needs a thin Mach-O binary; universal slices are not selected automatically")
            if info["encrypted"]:
                cleanup_output(ws, output)
                return {"status": "encrypted_binary_unsupported", "source": source,
                        "note": "Provide an unencrypted development build; no decryption is implemented"}
            if header["status"] != "recognized":
                raise ValueError("IL2CPP metadata header was not recognized")
            manifest = {"schema_version": 1, "source_package": source,
                        "bundle_identifier": contents.get("CFBundleIdentifier"),
                        "bundle_version": contents.get("CFBundleVersion"),
                        "binary": info["source"], "metadata": header["source"]}
            (output / "acquisition.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
            return {"status": "imported", "directory": ws.relative(output), **manifest}
        except BaseException:
            cleanup_output(ws, output)
            raise


@dataclass(frozen=True)
class Dumper:
    """Administrator-configured command; tool arguments cannot choose an executable."""
    command: tuple[str, ...]
    executable: Path
    timeout: int = 120

    @classmethod
    def configure(cls, path: str, dotnet: str | None = None) -> "Dumper":
        executable = Path(path).expanduser().resolve(strict=True)
        if not executable.is_file() or executable.suffix.lower() not in (".exe", ".dll"):
            raise ValueError("Configure an Il2CppDumper .exe or .dll")
        if executable.suffix.lower() == ".dll":
            runtime = dotnet or shutil.which("dotnet")
            if not runtime:
                raise ValueError("dotnet runtime is required for Il2CppDumper.dll")
            runner = Path(runtime).resolve(strict=True)
            return cls((str(runner), str(executable)), executable)
        return cls((str(executable),), executable)


def run_dump(ws: Workspace, native: str, metadata: str, game: str, build: str,
             dumper: Dumper | None) -> dict:
    if dumper is None:
        return {"status": "tool_not_configured", "required": "--il2cpp-dumper PATH",
                "next_step": "Configure an existing trusted Il2CppDumper installation at server startup"}
    if not game.strip() or not build.strip() or len(game) > 200 or len(build) > 200:
        raise ValueError("game and build must be nonempty labels of at most 200 characters")
    module = binary.inspect(ws, native)
    header = metadata_info(ws, metadata)
    if (module["format"] not in ("PE", "ELF", "Mach-O") or module.get("encrypted")
            or header["status"] != "recognized"):
        return {"status": "unsupported_input", "binary": module, "metadata": header}
    output = ws.new_directory()
    # Explicit argv, no shell, EOF on stdin: an interactive/manual-mode request cannot hang forever.
    # Temporary logs bound memory consumption. The tool remains a trusted, unsandboxed dependency.
    with tempfile.TemporaryFile() as log:
        try:
            result = subprocess.run([*dumper.command, str(ws.file(native)), str(ws.file(metadata)),
                                     str(output)], cwd=dumper.executable.parent,
                                    stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                    timeout=dumper.timeout, check=False)
            status = "completed" if result.returncode == 0 else "tool_failed"
            returncode = result.returncode
        except subprocess.TimeoutExpired:
            status, returncode = "timeout", None
        except OSError as exc:
            status, returncode = "launch_failed", None
            log.write(str(exc).encode("utf-8", "replace"))
        log.seek(0, 2)
        log.seek(max(0, log.tell() - 8192))
        log_tail = log.read(8192).decode("utf-8", "replace")
    dump_path = ws.relative(output / "dump.cs")
    snapshot = None
    if status == "completed" and (output / "dump.cs").is_file():
        try:
            snapshot = dumps.load(ws, dump_path, "il2cpp_cs")
            if not snapshot["count"]:
                status = "no_supported_entries"
        except (ValueError, TypeError, UnicodeError, OSError) as exc:
            status = "invalid_dump"
            log_tail += "\nDump parser: " + str(exc)[:500]
    elif status == "completed":
        status = "missing_dump"
    stable = (module["source"] == ws.evidence(native)
              and header["source"] == ws.evidence(metadata))
    if not stable:
        status = "input_changed"
    config_path = dumper.executable.parent / "config.json"
    manifest = {"schema_version": 1, "game": game, "build": build, "adapter": "il2cpp_dumper",
                "address_model": {"PE": "pe_rva", "ELF": "il2cppdumper_elf_va",
                                  "Mach-O": "il2cppdumper_macho_text_relative"}[module["format"]],
                "binary": module["source"], "metadata": header["source"],
                "tool": {"name": "Il2CppDumper", "sha256": _hash_file(dumper.executable),
                         "config_sha256": _hash_file(config_path) if config_path.is_file() else None},
                "status": status, "returncode": returncode, "runtime_validated": False}
    if snapshot and status == "completed":
        normalized = {"schema_version": 1, "build": manifest, "entries": snapshot["entries"]}
        (output / "offsets.json").write_text(json.dumps(normalized, indent=2), encoding="utf-8")
        manifest["dump"] = snapshot["source"]
        manifest["snapshot"] = ws.evidence(ws.relative(output / "offsets.json"))
    (output / "build.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return {"directory": ws.relative(output), "manifest": ws.relative(output / "build.json"),
            "dump_path": dump_path if snapshot else None, "count": snapshot["count"] if snapshot else 0,
            "log_tail_untrusted": log_tail, **manifest}


def _hash_file(path: Path) -> str:
    import hashlib
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def validate(ws: Workspace, snapshot_path: str, native: str,
             search: str = "", start: int = 0, limit: int = 100) -> dict:
    page = dumps.query(ws, snapshot_path, search, start=start, limit=limit)
    module = binary.inspect(ws, native)
    snapshot = dumps.load(ws, snapshot_path)
    mapping_info = binary.layout(ws, native) if module["format"] == "minidump" else module
    build = snapshot.get("build")
    expected = build.get("binary", {}).get("sha256") if isinstance(build, dict) else None
    identity = "matched" if expected == module["source"]["sha256"] else (
        "mismatch" if expected else "not_recorded")
    entries = []
    for entry in page["entries"]:
        kind, value = entry["kind"], entry["value"]
        model = build.get("address_model") if isinstance(build, dict) else None
        if kind == "rva" and model == "il2cppdumper_elf_va" and module["format"] == "ELF":
            kind = "va"
        elif (kind == "rva" and model == "il2cppdumper_macho_text_relative"
              and module["format"] == "Mach-O" and module.get("preferred_base") is not None):
            kind, value = "va", module["preferred_base"] + value
        mapping = binary.map_address(mapping_info, kind, value, module["source"]["size"])
        status = mapping["status"]
        if (status == "mapped" and entry["kind"] == "rva"
                and (snapshot["adapter"] == "il2cpp_cs" or (
                    isinstance(build, dict) and build.get("adapter") == "il2cpp_dumper"))
                and not mapping.get("executable")):
            status = "non_executable_method_candidate"
        if (status == "mapped" and entry.get("reported_file_offset") is not None
                and entry["reported_file_offset"] != mapping["file_offset"]):
            status = "dump_address_disagreement"
        if entry["kind"] == "rva" and entry["value"] == 0:
            status = "unresolved_zero_rva"
        if identity == "mismatch":
            status = "build_mismatch"
        entries.append({**entry, "check": status, "mapping": mapping,
                        "runtime_validated": False})
    return {"snapshot": page["source"], "binary": module["source"], "build_identity": identity,
            "validation_level": "static_file_mapping_only", "entries": entries,
            "total": page["total"], "next_start": page["next_start"],
            "note": "Mapping proves byte availability only, not symbol semantics or object layout"}
