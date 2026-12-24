"""Đồng bộ một folder trên máy với GitHub: kéo commit mới về, rồi đẩy commit của bạn lên.

    python scripts/sync.py                      # repo chứa file này
    python scripts/sync.py C:\\dev\\du-an     # repo khác

Không tự commit, không ghi đè và không force push. Hai bên cùng có commit mới thì dừng lại.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path


class SyncError(Exception):
    """Không đồng bộ được, chưa thay đổi gì thêm."""


def git(folder: Path, *args: str) -> str:
    done = subprocess.run(
        ["git", *args], cwd=folder, capture_output=True, text=True, encoding="utf-8",
        errors="replace", check=False,
    )  # fmt: skip
    if done.returncode:
        raise SyncError(done.stderr.strip() or f"git {args[0]} lỗi")
    return done.stdout.strip()


def sync(folder: Path) -> list[str]:
    if not folder.is_dir():
        raise SyncError(f"Không thấy folder {folder}")
    try:
        git(folder, "rev-parse", "--git-dir")
    except FileNotFoundError as error:
        raise SyncError("Máy chưa cài Git: https://git-scm.com/downloads") from error
    except SyncError as error:
        raise SyncError(f"{folder} chưa phải repo Git, hãy git clone repo về trước.") from error
    branch = git(folder, "branch", "--show-current")
    if not branch:
        raise SyncError("Không đứng ở nhánh nào. Hãy chạy: git switch main")

    git(folder, "fetch", "--prune", "origin")
    done = []
    remote = f"refs/remotes/origin/{branch}"
    if git(folder, "for-each-ref", remote):
        counts = git(folder, "rev-list", "--left-right", "--count", f"HEAD...{remote}")
        ahead, behind = map(int, counts.split())
        if ahead and behind:
            raise SyncError(
                f"Nhánh {branch} có {ahead} commit mới trên máy và {behind} commit mới trên "
                "GitHub. Hãy gộp hai bên trước: git pull --rebase"
            )
        if behind:
            git(folder, "merge", "--ff-only", remote)
            done.append(f"Đã kéo {behind} commit về nhánh {branch}.")
        if ahead:
            git(folder, "push", "origin", branch)
            done.append(f"Đã đẩy {ahead} commit của nhánh {branch} lên GitHub.")
    elif git(folder, "config", "--default", "", "--get", f"branch.{branch}.merge"):
        raise SyncError(
            f"Nhánh {branch} đã bị xóa trên GitHub, thường là vì đã merge. "
            "Hãy chạy: git switch main, rồi chạy lại sync."
        )
    else:
        git(folder, "push", "--set-upstream", "origin", branch)
        done.append(f"Đã đẩy nhánh mới {branch} lên GitHub.")

    if not done:
        done.append(f"Nhánh {branch} đã giống GitHub.")
    if changes := git(folder, "status", "--porcelain"):
        count = len(changes.splitlines())
        done.append(f"Còn {count} file chưa commit nên chưa được đẩy lên.")
    return done


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="replace")
    folders = [Path(arg) for arg in sys.argv[1:]] or [Path(__file__).resolve().parents[1]]
    failed = False
    for folder in folders:
        try:
            print(f"{folder}: " + " ".join(sync(folder)))
        except SyncError as error:
            failed = True
            print(f"{folder}: {error}", file=sys.stderr)
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
