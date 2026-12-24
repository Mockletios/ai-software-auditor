"""Source đang ở nhánh và commit nào, có thiếu commit của nhánh chính không.

Git đọc cấu hình trong `.git` của dự án, nên chỉ chạy trong sandbox. Không tải gì từ GitHub: số
commit được tính theo lần `git fetch` gần nhất trên máy.
"""

from __future__ import annotations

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
NO_HISTORY = (
    "Source không kèm lịch sử Git nên không biết thuộc nhánh nào và có phải bản mới nhất không."
)


def read(project: Project, sandbox: Sandbox) -> None:
    """Ghi kết quả vào `project`. Không đọc được thì ghi chú, không coi là bản mới nhất."""
    if not project.has_git_history:
        project.notes.append(NO_HISTORY)
        return
    try:
        output = sandbox.run(["sh", "-c", SCRIPT])
        if output.code != 0:
            raise ValueError(output.stderr)
        project.git = parse(output.stdout)
    except (SandboxError, KeyError, ValueError):
        project.notes.append("Không đọc được nhánh Git nên không biết có phải bản mới nhất không.")
        return
    if project.git.behind is None:
        project.notes.append(
            "Không có nhánh chính của GitHub để so nên không biết có mới nhất không."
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
    where = f"Nhánh {state.branch}" if state.branch else f"Commit {state.commit[:8]}"
    return f"Code cũ: {where} thiếu {state.behind} commit so với {state.base}."
