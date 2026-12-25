"""The sync command must not lose code on either side."""

import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parents[1] / "scripts/sync.py"
spec = importlib.util.spec_from_file_location("sync", SCRIPT)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def git(folder, *args):
    return subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
        cwd=folder, check=True, capture_output=True, text=True,
    ).stdout.strip()  # fmt: skip


def commit(folder, name):
    (folder / name).write_text(name, encoding="utf-8")
    git(folder, "add", name)
    git(folder, "commit", "-m", name)


@pytest.fixture
def copies(tmp_path):
    """Two folders connected to one fake "GitHub"."""
    git(tmp_path, "init", "--bare", "-b", "main", "hub")
    git(tmp_path, "clone", "hub", "one")
    git(tmp_path / "one", "switch", "-C", "main")
    commit(tmp_path / "one", "first")
    git(tmp_path / "one", "push", "-u", "origin", "main")
    git(tmp_path, "clone", "hub", "two")
    return tmp_path / "one", tmp_path / "two"


def test_pushes_then_pulls(copies):
    one, two = copies
    commit(one, "new")
    assert "Pushed 1 commits" in module.sync(one)[0]
    assert "Pulled 1 commits" in module.sync(two)[0]
    assert (two / "new").exists()
    assert "already matches GitHub" in module.sync(two)[0]


def test_uncommitted_work_is_kept_and_reported(copies):
    one, two = copies
    commit(one, "new")
    module.sync(one)
    (two / "draft").write_text("draft", encoding="utf-8")
    assert "1 files are not committed" in module.sync(two)[-1]
    assert (two / "draft").exists()


def test_uncommitted_edit_to_an_incoming_file_is_not_overwritten(copies):
    one, two = copies
    (one / "first").write_text("new", encoding="utf-8")
    git(one, "commit", "-am", "sua")
    module.sync(one)
    (two / "first").write_text("editing", encoding="utf-8")
    with pytest.raises(module.SyncError):
        module.sync(two)
    assert (two / "first").read_text(encoding="utf-8") == "editing"


def test_stops_when_both_sides_changed(copies):
    one, two = copies
    commit(one, "a")
    module.sync(one)
    commit(two, "b")
    before = git(two, "rev-parse", "HEAD")
    with pytest.raises(module.SyncError, match="Combine them"):
        module.sync(two)
    assert git(two, "rev-parse", "HEAD") == before


def test_new_branch_is_pushed_and_a_deleted_one_is_not_recreated(copies):
    one, two = copies
    git(one, "switch", "-c", "feature")
    commit(one, "a")
    assert "new branch feature" in module.sync(one)[0]
    git(two, "push", "origin", "--delete", "feature")
    with pytest.raises(module.SyncError, match="was deleted"):
        module.sync(one)


def test_folder_that_is_not_a_repo(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
    with pytest.raises(module.SyncError, match="is not a Git repo"):
        module.sync(tmp_path)


@pytest.mark.skipif(sys.platform != "win32", reason="only on Windows")
def test_windows_command(copies):
    one, two = copies
    commit(one, "new")
    command = str(SCRIPT.parents[1] / "sync.cmd")
    done = subprocess.run([command, str(one), str(two)], capture_output=True, check=False)
    assert done.returncode == 0, done.stderr
    assert "Pushed 1 commits" in done.stdout.decode("utf-8")
    assert (two / "new").exists()
