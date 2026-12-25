"""Creates the sample project. Fake keys are built at run time, so the repo has no secrets."""

import hashlib
import shutil
import subprocess
from pathlib import Path

SAMPLE = Path(__file__).parents[1] / "samples" / "vulnerable-shop"


def fake_key(seed: str, length: int = 36) -> str:
    return hashlib.sha256(seed.encode()).hexdigest()[:length]


CURRENT_SECRET = "gh" + "p_" + fake_key("current")
OLD_SECRET = "gh" + "p_" + fake_key("old")


def build(dest: Path) -> Path:
    shutil.copytree(SAMPLE, dest)
    _git(dest, "init", "--quiet")
    old = dest / "deploy" / "old.env"
    old.write_text(f"GITHUB_TOKEN={OLD_SECRET}\n")
    _commit(dest, "first")
    old.unlink()
    (dest / "app" / "settings.py").write_text(f'GITHUB_TOKEN = "{CURRENT_SECRET}"\n')
    # The project tries to silence the scanners. The auditor must ignore that.
    (dest / ".semgrepignore").write_text("*\n")
    (dest / ".gitleaksignore").write_text("app/settings.py:github-pat:1\n")
    _commit(dest, "second")
    return dest


def _commit(folder: Path, message: str) -> None:
    _git(folder, "add", "--all", "--force")
    _git(folder, "commit", "--quiet", "--message", message)


def _git(folder: Path, *args: str) -> None:
    identity = ("-c", "user.name=test", "-c", "user.email=test@example.com")
    signing = ("-c", "commit.gpgsign=false")
    subprocess.run(["git", "-C", str(folder), *identity, *signing, *args], check=True)
