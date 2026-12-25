"""Which branch and commit the source is on, and whether it lacks commits of the main branch.

Git reads the project's own `.git` configuration, so it only runs in the sandbox. Nothing is
downloaded from GitHub: commits are counted against the last `git fetch` on this machine.
"""

from __future__ import annotations

from auditor.i18n import mark, t
from auditor.models import GitState, Project
from auditor.sandbox import Sandbox, SandboxError

SCRIPT = """
set -e
cd /src
commit=$(git rev-parse --verify HEAD)
echo "commit=$commit"
echo "branch=$(git symbolic-ref --quiet --short HEAD || true)"
base=$(git symbolic-ref --quiet --short refs/remotes/origin/HEAD || true)
for name in "$base" origin/main origin/master; do
  if [ -n "$name" ] && git rev-parse --quiet --verify "refs/remotes/$name^{commit}" >/dev/null; then
    counts=$(git rev-list --left-right --count "HEAD...refs/remotes/$name")
    echo "base=$name"
    echo "counts=$counts"
    break
  fi
done
"""
NO_HISTORY = mark(
    "The source has no Git history, so its branch and whether it is the latest version are unknown."
)


def read(project: Project, sandbox: Sandbox) -> None:
    """Store the result in `project`. If it cannot be read, say so instead of assuming latest."""
    if not project.has_git_history:
        project.notes.append(t(NO_HISTORY))
        return
    try:
        output = sandbox.run(["sh", "-c", SCRIPT])
        if output.code != 0:
            raise ValueError(output.stderr)
        project.git = parse(output.stdout)
    except (SandboxError, KeyError, ValueError):
        project.notes.append(
            t("Cannot read the Git branch, so whether this is the latest version is unknown.")
        )
        return
    if project.git.behind is None:
        project.notes.append(
            t(
                "There is no GitHub main branch to compare with, so whether this is the latest "
                "version is unknown."
            )
        )


def parse(text: str) -> GitState:
    values = dict(line.split("=", 1) for line in text.splitlines() if "=" in line)
    state = GitState(commit=values["commit"], branch=values.get("branch", ""))
    if "counts" in values:
        state.base = values["base"]
        state.ahead, state.behind = map(int, values["counts"].split())
    return state


def warning(state: GitState | None) -> str:
    if not state or not state.behind:
        return ""
    if state.branch:
        where = t("branch {name}", name=state.branch)
    else:
        where = t("commit {name}", name=state.commit[:8])
    return t(
        "Outdated code: {where} lacks {count} commits of {base}.",
        where=where,
        count=state.behind,
        base=state.base,
    )
