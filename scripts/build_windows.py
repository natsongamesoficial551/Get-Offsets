"""Build an onedir distribution: no uv, external Python or runtime junctions."""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tomllib
import zipfile
from importlib import metadata
from pathlib import Path

from packaging.requirements import Requirement

ROOT = Path(__file__).resolve().parents[1]


def notices(target: Path) -> None:
    pending, seen, sections = ["get-offsets-mcp", "pyinstaller"], set(), []
    while pending:
        name = pending.pop()
        key = name.lower().replace("_", "-")
        if key in seen:
            continue
        seen.add(key)
        dist = metadata.distribution(name)
        sections.append(f"\n{'=' * 72}\n{dist.metadata['Name']} {dist.version}\n")
        if dist.metadata.get("License-Expression"):
            sections.append("License expression: " + dist.metadata["License-Expression"] + "\n")
        elif dist.metadata.get("License"):
            sections.append(dist.metadata["License"] + "\n")
        for file in dist.files or []:
            if ("licenses" in file.parts or file.name.lower().startswith(("license", "notice", "copying"))):
                path = dist.locate_file(file)
                if path.is_file() and path.stat().st_size < 2_000_000:
                    sections.append(f"\n--- {file} ---\n" + path.read_text(encoding="utf-8", errors="replace"))
        for dependency in dist.requires or []:
            req = Requirement(dependency)
            if req.marker is None or req.marker.evaluate({"extra": ""}):
                pending.append(req.name)
    license_path = Path(sys.base_prefix) / "LICENSE.txt"
    if license_path.is_file():
        sections.append("\nPython runtime\n" + license_path.read_text(encoding="utf-8", errors="replace"))
    target.write_text("\n".join(sections), encoding="utf-8")


def build(output: Path, work: Path) -> Path:
    if sys.platform != "win32" or sys.maxsize <= 2**32:
        raise SystemExit("Build on 64-bit Windows with a 64-bit Python interpreter")
    output.mkdir(parents=True, exist_ok=True)
    work.mkdir(parents=True, exist_ok=True)
    subprocess.run([
        sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--onedir", "--console",
        "--name", "get-offsets", "--distpath", str(output), "--workpath", str(work / "build"),
        "--specpath", str(work), "--paths", str(ROOT / "src"),
        "--collect-all", "capstone", "--collect-data", "mcp", "--collect-all", "mcp_types",
        "--collect-submodules", "mcp.server", "--collect-submodules", "mcp.shared",
        "--hidden-import", "anyio._backends._asyncio",
        "--copy-metadata", "mcp", "--copy-metadata", "mcp-types",
        str(ROOT / "scripts" / "windows_entry.py"),
    ], check=True)
    folder = output / "get-offsets"
    shutil.copy2(ROOT / "packaging" / "windows" / "configurar-mcp.cmd", folder)
    shutil.copy2(ROOT / "packaging" / "windows" / "LEIA-ME.txt", folder)
    notices(folder / "THIRD-PARTY-NOTICES.txt")
    version = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
    (folder / "build.json").write_text(json.dumps({"version": version, "platform": "windows-x64",
                                                  "python": sys.version, "uv_required": False,
                                                  "external_python_required": False}, indent=2), encoding="utf-8")
    archive = output / f"get-offsets-{version}-windows-x64.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as stream:
        for path in sorted(folder.rglob("*")):
            relative = path.relative_to(folder)
            if path.is_file() and relative.as_posix() != "mcp.json":
                stream.write(path, arcname=(Path("get-offsets") / relative).as_posix())
    with archive.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    archive.with_suffix(".zip.sha256").write_text(f"{digest}  {archive.name}\n", encoding="ascii")
    stable = output / "get-offsets-windows-x64.zip"
    shutil.copy2(archive, stable)
    stable.with_suffix(".zip.sha256").write_text(f"{digest}  {stable.name}\n", encoding="ascii")
    return archive


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    args = parser.parse_args()
    # Explicit caller-owned build directories; PyInstaller does not touch source artifacts.
    output_path, work_path = args.output.resolve(), args.work.resolve()
    os.chdir(ROOT)
    print(build(output_path, work_path))
