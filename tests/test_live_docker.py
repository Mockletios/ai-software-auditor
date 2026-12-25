"""Runs the sample shop in real Docker: finds every planted bug, with no false alarms."""

import shutil
import subprocess
from pathlib import Path

import pytest

from auditor.live import checks, profile
from auditor.live.environment import Environment
from auditor.models import RunState

pytestmark = pytest.mark.docker
SHOP = Path(__file__).parents[1] / "samples" / "live-shop"


@pytest.fixture(scope="module")
def source(tmp_path_factory):
    folder = tmp_path_factory.mktemp("live") / "live-shop"
    shutil.copytree(SHOP, folder)
    for path in (folder, *folder.parents[:3]):
        path.chmod(0o755)
    return folder


def audit(source, **env):
    shop = profile.load(SHOP / "profile")
    shop.app.env.update(env)
    result = checks.run(source, shop, runtime="runc", progress=print)
    assert {run.tool: (run.state, run.note) for run in result.runs if run.state != "done"} == {}
    return result


def test_finds_every_planted_bug(source):
    result = audit(source)
    rules = {finding.rule for finding in result.findings}
    assert any(rule.startswith("zap/40012") for rule in rules)  # XSS
    assert {rule for rule in rules if not rule.startswith("zap/")} == {
        "access/anonymous/GET-/reports",
        "access/user/GET-/admin/users",
        "rule/orders_are_private",
        "rule/home_page_works",
        "rule/coupon_works_once",
        "load/lost-writes",
        "fuzz/ValueError",
    }
    crash = next(item for item in result.findings if item.rule == "fuzz/ValueError")
    code = (source / crash.path).read_text("utf-8").splitlines()[crash.line - 1]
    assert "int(amount)" in code


def leftovers():
    commands = (["ps", "--all"], ["network", "ls"])
    listed = [
        subprocess.run(
            ["docker", *command, "--quiet", "--filter", "name=auditor-"],
            capture_output=True, text=True, check=True,
        )
        for command in commands
    ]  # fmt: skip
    return {line for done in listed for line in done.stdout.split()}


def test_fixed_app_has_no_findings_and_nothing_is_left_behind(source):
    before = leftovers()
    assert audit(source, FIXED="1").findings == []
    assert leftovers() <= before


def test_copy_has_no_internet(source):
    with Environment(source, profile.load(SHOP / "profile")) as env:
        code = "import socket; socket.create_connection(('1.1.1.1', 443), timeout=3)"
        assert env.run(["python3", "-c", code]).returncode != 0
        app = subprocess.run(
            ["docker", "exec", env._name("app"), "python", "-c", code],
            capture_output=True, text=True,
        )  # fmt: skip
        assert app.returncode != 0 and "unreachable" in app.stderr


def test_broken_app_is_reported_as_not_checked(source):
    shop = profile.load(SHOP / "profile")
    shop.app.command = ["python", "-c", "raise SystemExit('broken')"]
    result = checks.run(source, shop, runtime="runc", progress=print)
    assert {run.state for run in result.runs} == {RunState.FAILED}
    assert len(result.runs) == len(checks.CHECKS)
