import os
import stat
import zipfile

import pytest

from auditor import workspace
from auditor.workspace import IntakeError, prepare


def make_zip(path, files):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return str(path)


def test_extracts_zip(tmp_path):
    source = make_zip(tmp_path / "shop.zip", {"a/main.py": "x = 1", "node_modules/b.js": "1"})
    name, _ = prepare(source, tmp_path / "out")
    assert name == "shop"
    assert (tmp_path / "out/a/main.py").read_text() == "x = 1"
    assert not (tmp_path / "out/node_modules").exists()


@pytest.mark.parametrize("name", ["../evil.py", "a/../../evil.py", "/evil.py", "C:/evil", "..\\e"])
def test_rejects_paths_that_escape(tmp_path, name):
    source = make_zip(tmp_path / "bad.zip", {name: "x"})
    with pytest.raises(IntakeError, match="unsafe path"):
        prepare(source, tmp_path / "out")


def test_stops_zip_bomb_by_real_size(tmp_path):
    source = make_zip(tmp_path / "bomb.zip", {"big": b"0" * 5_000_000})
    assert os.path.getsize(source) < 50_000
    with pytest.raises(IntakeError, match="too large"):
        prepare(source, tmp_path / "out", max_bytes=1_000_000)


def test_stops_too_many_files(tmp_path):
    source = make_zip(tmp_path / "many.zip", {f"{i}.py": "" for i in range(20)})
    with pytest.raises(IntakeError, match="Too many files"):
        prepare(source, tmp_path / "out", max_files=10)


def test_skips_symlink_in_zip(tmp_path):
    path = tmp_path / "link.zip"
    with zipfile.ZipFile(path, "w") as archive:
        info = zipfile.ZipInfo("passwd")
        info.create_system = 3
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(info, "/etc/passwd")
        archive.writestr("ok.py", "")
    _, notes = prepare(str(path), tmp_path / "out")
    assert [file.name for file in (tmp_path / "out").iterdir()] == ["ok.py"]
    assert "symlink" in notes[0]


@pytest.mark.skipif(os.name == "nt", reason="Windows needs a special right to create symlinks")
def test_directory_copy_does_not_follow_symlinks(tmp_path):
    secret = tmp_path / "outside"
    secret.mkdir()
    (secret / "key").write_text("secret", encoding="utf-8")
    source = tmp_path / "project"
    source.mkdir()
    (source / "main.py").write_text("")
    (source / "file").symlink_to(secret / "key")
    (source / "folder").symlink_to(secret)
    prepare(str(source), tmp_path / "out")
    assert [file.name for file in (tmp_path / "out").iterdir()] == ["main.py"]


def test_removes_suppression_files_only_from_the_copy(tmp_path):
    source = tmp_path / "project"
    (source / "sub").mkdir(parents=True)
    (source / "sub/.semgrepignore").write_text("*")
    _, notes = prepare(str(source), tmp_path / "out")
    assert (source / "sub/.semgrepignore").exists()
    assert not (tmp_path / "out/sub/.semgrepignore").exists()
    assert "sub/.semgrepignore" in notes[0]


def test_comments_that_silence_scanners_do_not_work(tmp_path):
    source = tmp_path / "project"
    source.mkdir()
    text = "FROM a\n# trivy:ignore:DS-0002\nUSER root\n"
    (source / "Dockerfile").write_text(text)
    _, notes = prepare(str(source), tmp_path / "out")
    assert (source / "Dockerfile").read_text() == text
    copied = (tmp_path / "out/Dockerfile").read_text()
    assert "trivy:ignore" not in copied and len(copied) == len(text)
    assert "Dockerfile" in notes[0]


@pytest.mark.parametrize(
    "url",
    [
        "http://github.com/a/b",
        "https://evil.com/a/b",
        "https://github.com.evil.com/a/b",
        "https://user:pw@github.com/a/b",
        "git@github.com:a/b.git",
        "https://github.com/a/b --upload-pack=x",
    ],
)
def test_rejects_other_urls_before_running_git(tmp_path, monkeypatch, url):
    monkeypatch.setattr(workspace.subprocess, "run", lambda *a, **k: pytest.fail("git was called"))
    with pytest.raises(IntakeError):
        prepare(url, tmp_path / "out")
