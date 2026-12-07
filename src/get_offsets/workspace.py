"""Confine artifact access to one explicitly configured directory."""

import hashlib
import uuid
from pathlib import Path


class ArtifactError(ValueError):
    """Expected input rejection with a stable code and recovery instructions."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


class Workspace:
    def __init__(self, root: str | Path, max_bytes: int = 512 * 1024 * 1024):
        self.root = Path(root).expanduser().resolve(strict=True)
        if not self.root.is_dir():
            raise ValueError("Artifact root must be a directory")
        self.max_bytes = max_bytes

    def directory(self, name: str = ".") -> Path:
        path = self.resolve_input(name)
        if not path.is_dir():
            raise ArtifactError("not_a_directory", "Expected a directory inside the artifact root")
        return path

    def resolve_input(self, name: str) -> Path:
        path = (self.root / name).resolve()
        if not path.is_relative_to(self.root):
            raise ArtifactError("outside_artifact_root", "Path escapes the artifact root")
        if not path.exists():
            raise ArtifactError("artifact_not_found", "Artifact does not exist inside the configured root")
        return path

    def new_directory(self) -> Path:
        """Create a fresh result directory without replacing existing artifacts."""
        parent = (self.root / "_get_offsets").resolve()
        if not parent.is_relative_to(self.root):
            raise ValueError("Result directory escapes the artifact root")
        parent.mkdir(exist_ok=True)
        path = parent / uuid.uuid4().hex
        path.mkdir()
        return path

    def relative(self, path: Path) -> str:
        return path.resolve().relative_to(self.root).as_posix()

    def file(self, name: str) -> Path:
        path = self.resolve_input(name)
        if not path.is_file():
            raise ArtifactError("not_a_file", "Expected a regular file")
        if path.stat().st_size > self.max_bytes:
            raise ArtifactError("artifact_too_large", f"File exceeds {self.max_bytes} bytes")
        return path

    def evidence(self, name: str) -> dict:
        path = self.file(name)
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(block)
        return {"path": path.relative_to(self.root).as_posix(),
                "size": path.stat().st_size, "sha256": digest.hexdigest()}
