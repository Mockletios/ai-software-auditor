"""Blocks changes that are not recorded in the Changelog section of the changed module.

    python scripts/check_changelog.py --base origin/main

Each folder in OWNERS has its own README. A change to any file must add a line to the README that
owns that file. `.md` files need no line. A PR title with "[no-changelog]" (PR_TITLE) skips this.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HEADING = "## Changelog"
# The longest folder that matches a path owns the file. "" is the root of the repo.
OWNERS = (
    "src/auditor/adapters/",
    "src/auditor/live/",
    "src/auditor/",
    "docker/",
    "samples/",
    "tests/",
    "",
)


def owner_of(path: str) -> str:
    return next(folder for folder in OWNERS if path.startswith(folder)) + "README.md"


def entries(text: str) -> set[str]:
    _, _, log = text.partition(HEADING)
    return {line.strip() for line in log.splitlines() if line.startswith("- 20")}


def problems(changed: dict[str, tuple[str, str]]) -> list[str]:
    """`changed` maps a path to the old and new README, to see whether a line was added."""
    needed = {owner_of(path) for path in changed if not path.endswith(".md")}
    return [
        f"{readme}: add a line to the '{HEADING}' section"
        for readme in sorted(needed)
        if readme not in changed or not entries(changed[readme][1]) - entries(changed[readme][0])
    ]


def _git(*args: str) -> str:
    done = subprocess.run(
        ["git", *args], cwd=ROOT, capture_output=True, text=True, encoding="utf-8", check=True
    )
    return done.stdout


def _old(base: str, path: str) -> str:
    try:
        return _git("show", f"{base}:{path}")
    except subprocess.CalledProcessError:
        return ""  # New file


def main() -> int:
    parser = argparse.ArgumentParser(description="Check the changelog of each module")
    parser.add_argument("--base", required=True)
    base = _git("merge-base", parser.parse_args().base, "HEAD").strip()
    if "[no-changelog]" in os.environ.get("PR_TITLE", ""):
        return 0
    changed = {}
    for path in _git("diff", "--name-only", "-z", base, "HEAD").split("\0"):
        file = ROOT / path
        if path:
            is_readme = path.endswith("README.md")
            new = file.read_text("utf-8") if is_readme and file.is_file() else ""
            changed[path] = (_old(base, path) if is_readme else "", new)
    found = problems(changed)
    print("\n".join(found) or "Changelogs are complete")
    return bool(found)


if __name__ == "__main__":
    sys.exit(main())
