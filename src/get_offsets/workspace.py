"""Confine artifact access to one explicitly configured directory."""

import hashlib
from pathlib import Path


class Workspace:
    def __init__(self, root: str | Path, max_bytes: int = 512 * 1024 * 1024):
        self.root = Path(root).expanduser().resolve(strict=True)
        if not self.root.is_dir():
            raise ValueError("Artifact root must be a directory")
        self.max_bytes = max_bytes

    def file(self, name: str) -> Path:
        path = (self.root / name).resolve(strict=True)
        if not path.is_relative_to(self.root):
            raise ValueError("Path escapes the artifact root")
        if not path.is_file():
            raise ValueError("Expected a regular file")
        if path.stat().st_size > self.max_bytes:
            raise ValueError(f"File exceeds {self.max_bytes} bytes")
        return path

    def evidence(self, name: str) -> dict:
        path = self.file(name)
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(block)
        return {"path": path.relative_to(self.root).as_posix(),
                "size": path.stat().st_size, "sha256": digest.hexdigest()}
