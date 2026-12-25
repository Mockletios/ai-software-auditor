"""Syncs a local folder with GitHub: pulls new commits, then pushes yours.

    python scripts/sync.py                      # the repo of this file
    python scripts/sync.py C:\\dev\\my-app       # another repo

Never commits, overwrites or force pushes. Stops when both sides have new commits.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path


class SyncError(Exception):
    """Could not sync, nothing else was changed."""


def git(folder: Path, *args: str) -> str:
    done = subprocess.run(
        ["git", *args], cwd=folder, capture_output=True, text=True, encoding="utf-8",
        errors="replace", check=False,
    )  # fmt: skip
    if done.returncode:
        raise SyncError(done.stderr.strip() or f"git {args[0]} failed")
    return done.stdout.strip()


def sync(folder: Path) -> list[str]:
    if not folder.is_dir():
        raise SyncError(f"There is no folder {folder}")
    try:
        git(folder, "rev-parse", "--git-dir")
    except FileNotFoundError as error:
        raise SyncError("Git is not installed: https://git-scm.com/downloads") from error
    except SyncError as error:
        raise SyncError(f"{folder} is not a Git repo, clone the repo first.") from error
    branch = git(folder, "branch", "--show-current")
    if not branch:
        raise SyncError("Not on a branch. Run: git switch main")

    git(folder, "fetch", "--prune", "origin")
    done = []
    remote = f"refs/remotes/origin/{branch}"
    if git(folder, "for-each-ref", remote):
        counts = git(folder, "rev-list", "--left-right", "--count", f"HEAD...{remote}")
        ahead, behind = map(int, counts.split())
        if ahead and behind:
            raise SyncError(
                f"Branch {branch} has {ahead} new local commits and {behind} new commits on "
                "GitHub. Combine them first: git pull --rebase"
            )
        if behind:
            git(folder, "merge", "--ff-only", remote)
            done.append(f"Pulled {behind} commits into {branch}.")
        if ahead:
            git(folder, "push", "origin", branch)
            done.append(f"Pushed {ahead} commits of {branch} to GitHub.")
    elif git(folder, "config", "--default", "", "--get", f"branch.{branch}.merge"):
        raise SyncError(
            f"Branch {branch} was deleted on GitHub, usually because it was merged. "
            "Run: git switch main, then sync again."
        )
    else:
        git(folder, "push", "--set-upstream", "origin", branch)
        done.append(f"Pushed the new branch {branch} to GitHub.")

    if not done:
        done.append(f"{branch} already matches GitHub.")
    if changes := git(folder, "status", "--porcelain"):
        count = len(changes.splitlines())
        done.append(f"{count} files are not committed, so they were not pushed.")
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
