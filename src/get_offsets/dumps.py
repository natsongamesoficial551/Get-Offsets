"""Explicit adapters for Il2CppDumper-style dump.cs and normalized JSON."""

import json
import re

from .workspace import Workspace

NAMESPACE = re.compile(r"^\s*//\s*Namespace:\s*(.*)$")
TYPE = re.compile(r"\b(class|struct|enum|interface)\s+([^\s:{]+)")
FIELD = re.compile(r"^\s*(?P<decl>[^/\n;]+?)\s+(?P<name>[\w<>]+);\s*//\s*0x(?P<value>[0-9a-fA-F]+)\s*$")
METHOD = re.compile(r"\bRVA:\s*0x([0-9a-fA-F]+)\s+Offset:\s*(0x[0-9a-fA-F]+|-1)\s+VA:\s*0x([0-9a-fA-F]+)")
KINDS = {"field_offset", "rva", "file_offset", "va"}


def parse_cs(text: str) -> list[dict]:
    namespace, owner, pending = "", "", None
    entries = []
    for line_number, line in enumerate(text.splitlines(), 1):
        if match := NAMESPACE.match(line):
            namespace, owner, pending = match[1].strip(), "", None
            continue
        if not line.lstrip().startswith("//") and (match := TYPE.search(line)):
            owner = f"{namespace}.{match[2]}" if namespace else match[2]
            pending = None
            continue
        if match := METHOD.search(line):
            pending = (int(match[1], 16), line_number,
                       int(match[2], 16) if match[2] != "-1" else None, int(match[3], 16))
            continue
        if not owner:
            continue
        if match := FIELD.match(line):
            entries.append({"owner": owner, "name": match["name"], "kind": "field_offset",
                            "value": int(match["value"], 16), "line": line_number})
        elif pending and line.strip() and not line.lstrip().startswith("//"):
            if "(" in line:
                signature = line.split("{", 1)[0].strip()
                entries.append({"owner": owner, "name": signature, "kind": "rva",
                                "value": pending[0], "line": pending[1],
                                "reported_file_offset": pending[2], "reported_va": pending[3]})
            pending = None
    return entries


def validate_entries(value: object) -> list[dict]:
    if not isinstance(value, list) or len(value) > 100_000:
        raise ValueError("entries must be an array with at most 100000 records")
    seen = set()
    for entry in value:
        if not isinstance(entry, dict):
            raise TypeError("Each entry must be an object")
        if not all(isinstance(entry.get(k), str) and entry[k] for k in ("owner", "name")):
            raise ValueError("Each entry requires nonempty owner and name strings")
        if entry.get("kind") not in KINDS:
            raise ValueError(f"kind must be one of {sorted(KINDS)}")
        number = entry.get("value")
        if type(number) is not int or not 0 <= number < 2**64:
            raise ValueError("value must be an unsigned 64-bit integer")
        key = (entry["owner"], entry["name"], entry["kind"])
        if key in seen:
            raise ValueError(f"Ambiguous duplicate entry: {key}")
        seen.add(key)
    return value


def load(ws: Workspace, name: str, adapter: str = "auto") -> dict:
    path = ws.file(name)
    if path.stat().st_size > 32 * 1024 * 1024:
        raise ValueError("Text dump limit is 32 MiB; split larger dumps first")
    if adapter == "auto":
        adapter = "json" if path.suffix.lower() == ".json" else "il2cpp_cs"
    text = path.read_text(encoding="utf-8-sig")
    build = None
    if adapter == "il2cpp_cs":
        entries = validate_entries(parse_cs(text))
    elif adapter == "json":
        obj = json.loads(text)
        if not isinstance(obj, dict) or obj.get("schema_version") != 1:
            raise ValueError("Expected snapshot object with schema_version=1")
        entries = validate_entries(obj.get("entries"))
        build = obj.get("build")
        if build is not None:
            if not isinstance(build, dict) or not isinstance(build.get("binary"), dict):
                raise ValueError("build requires a binary identity object")
            if not re.fullmatch(r"[0-9a-f]{64}", str(build["binary"].get("sha256", ""))):
                raise ValueError("build.binary.sha256 must be a lowercase SHA-256 digest")
    else:
        raise ValueError("Unknown adapter; choose auto, json, or il2cpp_cs")
    return {"schema_version": 1, "source": ws.evidence(name), "adapter": adapter,
            "entries": entries, "count": len(entries), "build": build}


def query(ws: Workspace, name: str, search: str = "", adapter: str = "auto",
          start: int = 0, limit: int = 100) -> dict:
    if start < 0 or not 1 <= limit <= 1000:
        raise ValueError("start must be nonnegative; limit must be 1..1000")
    snapshot = load(ws, name, adapter)
    term = search.casefold()
    matches = [e for e in snapshot["entries"]
               if term in (e["owner"] + " " + e["name"]).casefold()]
    return {"source": snapshot["source"], "adapter": snapshot["adapter"], "build": snapshot["build"],
            "total": len(matches), "entries": matches[start:start + limit],
            "next_start": start + limit if start + limit < len(matches) else None,
            "status": "parsed" if snapshot["count"] else "no_supported_entries"}


def compare(ws: Workspace, old: str, new: str, start: int = 0, limit: int = 100) -> dict:
    if start < 0 or not 1 <= limit <= 1000:
        raise ValueError("Invalid pagination")
    before, after = load(ws, old), load(ws, new)
    def index(snapshot):
        return {(e["owner"], e["name"], e["kind"]): e["value"] for e in snapshot["entries"]}
    a, b = index(before), index(after)
    changes = []
    for key in sorted(a.keys() | b.keys()):
        if key in a and key in b and a[key] == b[key]:
            continue
        changes.append({"owner": key[0], "name": key[1], "kind": key[2],
                        "old": a.get(key), "new": b.get(key),
                        "status": "added" if key not in a else "removed" if key not in b else "changed"})
    return {"before": before["source"], "after": after["source"],
            "before_build": before["build"], "after_build": after["build"], "total": len(changes),
            "changes": changes[start:start + limit],
            "next_start": start + limit if start + limit < len(changes) else None}
