"""The report must say so when the scanned source is outdated."""

import subprocess

import pytest
from test_core import finding, result

from auditor import git_state, pipeline, report, scoring
from auditor.models import Gate, GitState, Project, Severity, Status
from auditor.sandbox import Output, Sandbox

SHA = "a" * 40


class FakeSandbox:
    def __init__(self, stdout="", code=0):
        self.output = Output(code=code, stdout=stdout, stderr="fatal", seconds=0)

    def run(self, _args):
        return self.output


def read(sandbox, *, history=True) -> Project:
    project = Project(name="p", source="p", has_git_history=history)
    git_state.read(project, sandbox)
    return project


def test_reads_branch_and_distance():
    project = read(FakeSandbox(f"commit={SHA}\nbranch=a=b\nbase=origin/main\ncounts=1\t21\n"))
    assert project.git == GitState(commit=SHA, branch="a=b", base="origin/main", ahead=1, behind=21)
    assert project.notes == []


@pytest.mark.parametrize(
    ("project", "note"),
    [
        (read(FakeSandbox(), history=False), "no Git history"),
        (read(FakeSandbox(code=128)), "Cannot read the Git branch"),
        (read(FakeSandbox("")), "Cannot read the Git branch"),
        (read(FakeSandbox(f"commit={SHA}\nbranch=x\n")), "no GitHub main branch"),
    ],
)
def test_unknown_state_is_said_out_loud(project, note):
    assert note in project.notes[0]
    assert git_state.warning(project.git) == ""


def test_old_code_needs_review_and_comes_first():
    old = GitState(commit=SHA, branch="cu", base="origin/main", behind=21)
    text = git_state.warning(old)
    assert text == "Outdated code: branch cu lacks 21 commits of origin/main."
    assert scoring.gate([], [], outdated=text) == (Gate.NEEDS_REVIEW, [text])
    confirmed = finding(severity=Severity.CRITICAL, status=Status.CONFIRMED)
    gate, reasons = scoring.gate([confirmed], [], outdated=text)
    assert gate is Gate.BLOCKED and reasons[0] == text and len(reasons) == 2
    assert git_state.warning(old.model_copy(update={"behind": 0, "ahead": 3})) == ""
    detached = old.model_copy(update={"branch": ""})
    assert "commit aaaaaaaa lacks 21" in git_state.warning(detached)


def test_report_shows_branch_escaped():
    audit = result([])
    audit.project.git = GitState(commit=SHA, branch="<b>x", base="origin/main", ahead=1, behind=21)
    html = report.render(audit)
    assert "&lt;b&gt;x (aaaaaaaa)" in html and "<b>x" not in html
    assert "21 commits behind, 1 commits ahead" in html


def git(folder, *args):
    identity = ("-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false")
    subprocess.run(["git", "-C", str(folder), *identity, *args], check=True, capture_output=True)


@pytest.fixture
def clone(tmp_path):
    """A clone on branch `cu` with 1 commit of its own, lacking 2 commits of the main branch."""
    origin, folder = tmp_path / "origin", tmp_path / "clone"
    git(tmp_path, "init", "--quiet", "--initial-branch=main", str(origin))
    git(origin, "commit", "--quiet", "--allow-empty", "-m", "1")
    git(tmp_path, "clone", "--quiet", str(origin), str(folder))
    git(folder, "switch", "--quiet", "-c", "cu")
    git(folder, "commit", "--quiet", "--allow-empty", "-m", "own")
    for name in "23":
        git(origin, "commit", "--quiet", "--allow-empty", "-m", name)
    git(folder, "fetch", "--quiet")
    tmp_path.chmod(0o755)
    return folder


@pytest.mark.docker
def test_real_repo(clone):
    state = read(Sandbox(clone)).git
    assert (state.branch, state.base, state.ahead, state.behind) == ("cu", "origin/main", 1, 2)
    git(clone, "remote", "set-head", "origin", "--delete")
    assert read(Sandbox(clone)).git.behind == 2
    git(clone, "checkout", "--quiet", "--detach", "origin/main")
    state = read(Sandbox(clone)).git
    assert (state.branch, state.behind) == ("", 0)


@pytest.mark.docker
def test_scan_warns_about_old_code(clone):
    audit = pipeline.audit(str(clone))
    assert audit.gate is Gate.NEEDS_REVIEW
    assert audit.gate_reasons[0] == "Outdated code: branch cu lacks 2 commits of origin/main."


@pytest.mark.docker
def test_repo_without_commit_is_unknown(tmp_path):
    git(tmp_path, "init", "--quiet")
    tmp_path.chmod(0o755)
    assert "Cannot read the Git branch" in read(Sandbox(tmp_path)).notes[0]
