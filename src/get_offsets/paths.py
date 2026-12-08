"""Portable data paths independent of the install directory and client's cwd."""

import os
import sys
from pathlib import Path


def default_artifact_directory() -> Path:
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
    return base / "GetOffsets" / "artifacts"


def prepare_workspace_root(root: str | None) -> tuple[Path, bool]:
    """Create only the automatic data directory; explicit roots must already exist."""
    if root is not None:
        return Path(root).expanduser().resolve(strict=True), False
    path = default_artifact_directory().expanduser().resolve()
    path.mkdir(parents=True, exist_ok=True)
    return path, True
