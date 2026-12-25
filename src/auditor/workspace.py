"""Takes source code (folder, ZIP, GitHub) and copies it into a clean temporary folder.

The audited source is untrusted data: none of its files run here, symlinks are not followed, and
size limits stop a malicious archive from filling the disk.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import zipfile
from pathlib import Path, PurePosixPath

from auditor.i18n import t

MAX_FILES = 100_000
MAX_TOTAL_BYTES = 2 * 1024**3
CLONE_TIMEOUT = 600
SKIP_DIRS = {"node_modules", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache"}
# The audited project cannot silence findings with the scanners' own configuration files.
SUPPRESSION_FILES = {".semgrepignore", ".gitleaksignore", ".gitleaks.toml", ".trivyignore"}
# Trivy has no option to ignore these comments, so they are changed in the copy.
INLINE_IGNORE = re.compile(rb"(?i)(trivy|tfsec):ignore")
MAX_COMMENT_SCAN = 5 * 1024**2
GITHUB_URL = re.compile(r"https://github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?/?")


class IntakeError(Exception):
    """The input is invalid or exceeds a safety limit."""


class _Budget:
    def __init__(self, max_files: int, max_bytes: int) -> None:
        self.files_left = max_files
        self.bytes_left = max_bytes

    def add_file(self) -> None:
        self.files_left -= 1
        if self.files_left < 0:
            raise IntakeError(t("Too many files, stopped to protect this machine."))

    def add_bytes(self, count: int) -> None:
        self.bytes_left -= count
        if self.bytes_left < 0:
            raise IntakeError(t("The source is too large, stopped to protect this machine."))


def prepare(
    source: str,
    dest: Path,
    *,
    max_files: int = MAX_FILES,
    max_bytes: int = MAX_TOTAL_BYTES,
) -> tuple[str, list[str]]:
    """Put the source into `dest`. Returns the project name and notes for the report."""
    budget = _Budget(max_files, max_bytes)
    notes: list[str] = []
    dest.mkdir(parents=True)
    if source.startswith(("https://", "http://", "git@", "ssh://")):
        name = _clone(source, dest)
    else:
        path = Path(source)
        if path.is_dir():
            name = path.resolve().name
            _copy_dir(path, dest, budget, notes)
        elif path.is_file() and zipfile.is_zipfile(path):
            name = path.stem
            _extract_zip(path, dest, budget, notes)
        else:
            raise IntakeError(
                t("Not a folder, ZIP file or GitHub address: {source}", source=source)
            )
    _sanitize(dest, notes)
    return name, notes


def _clone(url: str, dest: Path) -> str:
    match = GITHUB_URL.fullmatch(url)
    if not match:
        raise IntakeError(t("Only addresses like https://github.com/owner/repository are accepted"))
    env = os.environ | {"GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1"}
    command = [
        "git", "-c", "core.hooksPath=/dev/null", "-c", "core.symlinks=false",
        "-c", "protocol.file.allow=never", "clone", "--quiet", "--no-recurse-submodules",
        "--", f"https://github.com/{match[1]}/{match[2]}.git", str(dest),
    ]  # fmt: skip
    try:
        done = subprocess.run(
            command, env=env, capture_output=True, text=True, timeout=CLONE_TIMEOUT, check=False
        )
    except FileNotFoundError as error:
        raise IntakeError(t("Git is not installed.")) from error
    except subprocess.TimeoutExpired as error:
        raise IntakeError(t("Downloading the repository took too long, stopped.")) from error
    if done.returncode != 0:
        detail = done.stderr.strip()[-500:]
        raise IntakeError(t("Cannot download the repository: {detail}", detail=detail))
    return match[2]


def _copy_dir(source: Path, dest: Path, budget: _Budget, notes: list[str]) -> None:
    skipped_links = 0
    for folder, dirs, files in os.walk(source, followlinks=False):
        here = Path(folder)
        target = dest / here.relative_to(source)
        target.mkdir(exist_ok=True)
        kept = [d for d in dirs if d not in SKIP_DIRS and not (here / d).is_symlink()]
        skipped_links += sum((here / d).is_symlink() for d in dirs)
        dirs[:] = kept
        for name in files:
            path = here / name
            if not stat.S_ISREG(path.lstat().st_mode):
                skipped_links += 1
                continue
            budget.add_file()
            with path.open("rb") as reader, (target / name).open("wb") as writer:
                _copy_stream(reader, writer, budget)
    if skipped_links:
        notes.append(t("Skipped {count} symlinks or special files.", count=skipped_links))


def _extract_zip(path: Path, dest: Path, budget: _Budget, notes: list[str]) -> None:
    skipped_links = 0
    with zipfile.ZipFile(path) as archive:
        for info in archive.infolist():
            parts = PurePosixPath(info.filename.replace("\\", "/")).parts
            unsafe = ".." in parts or any(":" in part for part in parts)
            if not parts or parts[0] == "/" or unsafe:
                raise IntakeError(
                    t("The ZIP file has an unsafe path: {path!r}", path=info.filename)
                )
            if stat.S_ISLNK(info.external_attr >> 16):
                skipped_links += 1
                continue
            if info.flag_bits & 0x1:
                raise IntakeError(t("The ZIP file has a password. Extract it and use the folder."))
            if SKIP_DIRS.intersection(parts[:-1]):
                continue
            target = dest.joinpath(*parts)
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            budget.add_file()
            target.parent.mkdir(parents=True, exist_ok=True)
            # Count the real bytes while extracting, not the size written in the ZIP file.
            with archive.open(info) as reader, target.open("wb") as writer:
                _copy_stream(reader, writer, budget)
    if skipped_links:
        notes.append(t("Skipped {count} symlinks in the ZIP file.", count=skipped_links))


def _copy_stream(reader, writer, budget: _Budget) -> None:
    while chunk := reader.read(1024 * 1024):
        budget.add_bytes(len(chunk))
        writer.write(chunk)


def _sanitize(dest: Path, notes: list[str]) -> None:
    """Remove files that silence findings, and let the sandbox user read the source."""
    removed, disarmed = [], []
    dest.chmod(0o755)
    for folder, dirs, files in os.walk(dest):
        here = Path(folder)
        for name in dirs:
            (here / name).chmod(0o755)
        for name in files:
            path = here / name
            if name in SUPPRESSION_FILES and ".git" not in path.relative_to(dest).parts:
                path.unlink()
                removed.append(path.relative_to(dest).as_posix())
            else:
                path.chmod(0o644)
                if _disarm(path, dest):
                    disarmed.append(path.relative_to(dest).as_posix())
    if disarmed:
        files = ", ".join(sorted(disarmed))
        notes.append(t("Comments that silence findings were ignored in: {files}", files=files))
    if removed:
        files = ", ".join(sorted(removed))
        notes.append(t("Files that silence findings were ignored: {files}", files=files))


def _disarm(path: Path, dest: Path) -> bool:
    if ".git" in path.relative_to(dest).parts or path.stat().st_size > MAX_COMMENT_SCAN:
        return False
    text, count = INLINE_IGNORE.subn(rb"\1:ign0re", path.read_bytes())
    if count:
        path.write_bytes(text)
    return bool(count)


def remove(path: Path) -> None:
    """Delete the temporary folder, including read-only files in .git on Windows."""

    def retry(function, failed_path, _error) -> None:
        os.chmod(failed_path, stat.S_IWRITE | stat.S_IREAD)
        function(failed_path)

    if not path.exists():
        return
    try:
        shutil.rmtree(path, onexc=retry)
    except TypeError:  # Python 3.11 has no onexc
        shutil.rmtree(path, onerror=retry)
