import asyncio
import sys

import pytest
from mcp import Client, StdioServerParameters

from get_offsets import paths


@pytest.mark.parametrize("platform", ["win32", "darwin", "linux"])
def test_default_data_paths(monkeypatch, tmp_path, platform):
    monkeypatch.setattr(paths.sys, "platform", platform)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "Local App Data"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg data"))
    monkeypatch.setattr(paths.Path, "home", classmethod(lambda cls: tmp_path))
    root, selectable = paths.prepare_workspace_root(None)
    assert root.is_dir() and selectable
    assert root.is_relative_to(tmp_path)
    assert root.name == "artifacts"
    assert paths.prepare_workspace_root(None)[0] == root


def test_explicit_root_not_created(tmp_path):
    with pytest.raises(FileNotFoundError):
        paths.prepare_workspace_root(str(tmp_path / "missing"))
    assert not (tmp_path / "missing").exists()
    root, selectable = paths.prepare_workspace_root(str(tmp_path))
    assert root == tmp_path.resolve() and not selectable


def test_stdio_no_root_from_unrelated_cwd(tmp_path, monkeypatch):
    monkeypatch.delenv("GET_OFFSETS_ROOT", raising=False)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    unrelated = tmp_path / "unrelated folder"
    unrelated.mkdir()

    async def scenario():
        params = StdioServerParameters(command=sys.executable,
                                      args=["-m", "get_offsets.server"], cwd=str(unrelated))
        async with Client(params) as client:
            caps = (await client.call_tool("capabilities", {})).structured_content
            assert caps["root_selection_enabled"]
            assert caps["artifact_root"] != str(unrelated)
            assert caps["version"] == "0.3.0"
    asyncio.run(scenario())
