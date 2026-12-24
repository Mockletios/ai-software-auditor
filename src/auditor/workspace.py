"""Nhận source code (thư mục, ZIP, GitHub) và chép vào một thư mục tạm sạch.

Source được audit là dữ liệu không tin cậy: không chạy file nào của nó ở đây, không theo symlink,
và giới hạn dung lượng để file nén độc hại không làm đầy ổ đĩa.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import zipfile
from pathlib import Path, PurePosixPath

MAX_FILES = 100_000
MAX_TOTAL_BYTES = 2 * 1024**3
CLONE_TIMEOUT = 600
SKIP_DIRS = {"node_modules", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache"}
# Dự án được audit không được tự tắt cảnh báo bằng file cấu hình của công cụ quét.
SUPPRESSION_FILES = {".semgrepignore", ".gitleaksignore", ".gitleaks.toml", ".trivyignore"}
# Trivy không có tùy chọn bỏ qua comment tắt cảnh báo, nên sửa comment đó trong bản chép.
INLINE_IGNORE = re.compile(rb"(?i)(trivy|tfsec):ignore")
MAX_COMMENT_SCAN = 5 * 1024**2
GITHUB_URL = re.compile(r"https://github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?/?")


class IntakeError(Exception):
    """Đầu vào không hợp lệ hoặc vượt giới hạn an toàn."""


class _Budget:
    def __init__(self, max_files: int, max_bytes: int) -> None:
        self.files_left = max_files
        self.bytes_left = max_bytes

    def add_file(self) -> None:
        self.files_left -= 1
        if self.files_left < 0:
            raise IntakeError("Có quá nhiều file, dừng để bảo vệ máy.")

    def add_bytes(self, count: int) -> None:
        self.bytes_left -= count
        if self.bytes_left < 0:
            raise IntakeError("Source quá lớn sau khi giải nén, dừng để bảo vệ máy.")


def prepare(
    source: str,
    dest: Path,
    *,
    max_files: int = MAX_FILES,
    max_bytes: int = MAX_TOTAL_BYTES,
) -> tuple[str, list[str]]:
    """Đưa source vào `dest`. Trả về tên dự án và các ghi chú cho báo cáo."""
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
            raise IntakeError(f"Không phải thư mục, file ZIP hay địa chỉ GitHub: {source}")
    _sanitize(dest, notes)
    return name, notes


def _clone(url: str, dest: Path) -> str:
    match = GITHUB_URL.fullmatch(url)
    if not match:
        raise IntakeError("Chỉ nhận địa chỉ dạng https://github.com/chu-so-huu/ten-repo")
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
        raise IntakeError("Máy chưa cài git.") from error
    except subprocess.TimeoutExpired as error:
        raise IntakeError("Tải repo quá lâu, đã dừng.") from error
    if done.returncode != 0:
        raise IntakeError(f"Không tải được repo: {done.stderr.strip()[-500:]}")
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
        notes.append(f"Bỏ qua {skipped_links} symlink hoặc file đặc biệt.")


def _extract_zip(path: Path, dest: Path, budget: _Budget, notes: list[str]) -> None:
    skipped_links = 0
    with zipfile.ZipFile(path) as archive:
        for info in archive.infolist():
            parts = PurePosixPath(info.filename.replace("\\", "/")).parts
            unsafe = ".." in parts or any(":" in part for part in parts)
            if not parts or parts[0] == "/" or unsafe:
                raise IntakeError(f"File ZIP có đường dẫn không an toàn: {info.filename!r}")
            if stat.S_ISLNK(info.external_attr >> 16):
                skipped_links += 1
                continue
            if info.flag_bits & 0x1:
                raise IntakeError("File ZIP có mật khẩu, hãy giải nén rồi đưa thư mục vào.")
            if SKIP_DIRS.intersection(parts[:-1]):
                continue
            target = dest.joinpath(*parts)
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            budget.add_file()
            target.parent.mkdir(parents=True, exist_ok=True)
            # Đếm byte thật khi giải nén, không tin kích thước ghi trong file ZIP.
            with archive.open(info) as reader, target.open("wb") as writer:
                _copy_stream(reader, writer, budget)
    if skipped_links:
        notes.append(f"Bỏ qua {skipped_links} symlink trong file ZIP.")


def _copy_stream(reader, writer, budget: _Budget) -> None:
    while chunk := reader.read(1024 * 1024):
        budget.add_bytes(len(chunk))
        writer.write(chunk)


def _sanitize(dest: Path, notes: list[str]) -> None:
    """Bỏ file tắt cảnh báo và cho phép user không đặc quyền trong sandbox đọc source."""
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
        notes.append("Không áp dụng comment tắt cảnh báo trong: " + ", ".join(sorted(disarmed)))
    if removed:
        notes.append("Không áp dụng file tắt cảnh báo của dự án: " + ", ".join(sorted(removed)))


def _disarm(path: Path, dest: Path) -> bool:
    if ".git" in path.relative_to(dest).parts or path.stat().st_size > MAX_COMMENT_SCAN:
        return False
    text, count = INLINE_IGNORE.subn(rb"\1:ign0re", path.read_bytes())
    if count:
        path.write_bytes(text)
    return bool(count)


def remove(path: Path) -> None:
    """Xóa thư mục tạm, kể cả file chỉ đọc trong .git trên Windows."""

    def retry(function, failed_path, _error) -> None:
        os.chmod(failed_path, stat.S_IWRITE | stat.S_IREAD)
        function(failed_path)

    if not path.exists():
        return
    try:
        shutil.rmtree(path, onexc=retry)
    except TypeError:  # Python 3.11 chưa có onexc
        shutil.rmtree(path, onerror=retry)
