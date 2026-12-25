"""With real Docker: is the sandbox locked down, and is every planted bug found."""

import json
import subprocess
from pathlib import Path

import pytest
import sample

from auditor import pipeline, report, server_report, workspace
from auditor.adapters import Trivy
from auditor.models import Gate, Project, RunState
from auditor.sandbox import IMAGE, Limits, Sandbox, SandboxError

pytestmark = pytest.mark.docker
EXPECTED = json.loads((Path(__file__).parent / "expected_findings.json").read_text("utf-8"))


@pytest.fixture(scope="module")
def result(tmp_path_factory):
    return pipeline.audit(str(sample.build(tmp_path_factory.mktemp("audit") / "shop")))


@pytest.fixture
def sandbox(tmp_path):
    (tmp_path / "hello.txt").write_text("naïve café", encoding="utf-8")
    tmp_path.chmod(0o755)
    return Sandbox(tmp_path)


@pytest.mark.parametrize("expected", EXPECTED, ids=lambda item: item["what"])
def test_finds_planted_bug(result, expected):
    at_place = [
        finding
        for finding in result.findings
        if (finding.path, finding.line) == (expected["path"], expected["line"])
    ]
    assert any(
        finding.rule == expected.get("rule") or expected.get("cwe") in finding.cwe
        for finding in at_place
    ), [finding.rule for finding in at_place]


def test_every_tool_ran(result):
    assert {run.tool: run.state for run in result.runs} == {
        tool: RunState.DONE
        for tool in ("Gitleaks", "Semgrep", "Trivy", "Ruff", "ESLint", "Gixy", "systemd")
    }


def test_result_is_blocked_and_leaks_no_secret(result):
    assert result.gate is Gate.BLOCKED
    output = report.render(result) + result.model_dump_json()
    assert sample.CURRENT_SECRET not in output
    assert sample.OLD_SECRET not in output


def python(sandbox: Sandbox, code: str):
    return sandbox.run(["python3", "-c", code])


def test_source_is_readable_but_not_writable(sandbox):
    assert "naïve café" in python(sandbox, "print(open('/src/hello.txt').read())").stdout
    output = python(sandbox, "open('/src/new.txt', 'w')")
    assert output.code != 0 and "Read-only" in output.stderr


def test_no_network(sandbox):
    code = "import socket; socket.create_connection(('1.1.1.1', 443), timeout=3)"
    output = python(sandbox, code)
    assert output.code != 0 and "unreachable" in output.stderr
    interfaces = python(sandbox, "import os; print(os.listdir('/sys/class/net'))").stdout
    assert "eth0" not in interfaces


def test_no_privileges_and_no_host_secrets(sandbox, monkeypatch):
    monkeypatch.setenv("AUDITOR_TEST_SECRET", "khong-duoc-lot-vao")
    code = (
        "import os; print(os.getuid(), dict(os.environ)); print(open('/proc/self/status').read())"
    )
    stdout = python(sandbox, code).stdout
    assert stdout.startswith("65534 ")
    assert "khong-duoc-lot-vao" not in stdout
    assert "CapEff:\t0000000000000000" in stdout
    assert "NoNewPrivs:\t1" in stdout


def test_host_files_are_not_visible(sandbox, tmp_path):
    output = python(sandbox, f"import os; print(os.path.exists({str(tmp_path)!r}))")
    assert output.stdout.strip() == "False"
    assert "docker.sock" not in python(sandbox, "print(open('/proc/mounts').read())").stdout


def test_timeout_stops_the_container(tmp_path):
    sandbox = Sandbox(tmp_path, limits=Limits(timeout=2))
    with pytest.raises(SandboxError, match="Stopped after 2 seconds"):
        python(sandbox, "import time; time.sleep(60)")


def test_trivy_ignores_comments_that_silence_it(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    (project / "Dockerfile").write_text("FROM a:1\n# trivy:ignore:DS-0002\nUSER root\n")
    workspace.prepare(str(project), tmp_path / "copy")
    tmp_path.chmod(0o755)
    (command,) = Trivy().commands(Project(name="p", source="p"))
    output = Sandbox(tmp_path / "copy").run(command.args)
    assert "misconfig/DS-0002" in {finding.rule for finding in Trivy().parse(output)}


def server_check(setup: str) -> dict[str, str]:
    """Run the server check script as root in a container and return the result of each line."""
    script = Path(__file__).parents[1] / "scripts" / "server_check.sh"
    done = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--user", "0",
         "--mount", f"type=bind,source={script},target=/check.sh,readonly",
         IMAGE, "bash", "-c", f"mkdir -p /opt/app; {setup}; bash /check.sh /opt/app"],
        capture_output=True, text=True, encoding="utf-8", check=True,
    )  # fmt: skip
    return {text: state for state, _, text in server_report.parse(done.stdout).results}


def test_server_check_finds_problems_and_passes_a_clean_machine():
    bad = server_check(
        "echo 'x::0:0::/:/bin/sh' >> /etc/passwd; echo 'x::1::::::' >> /etc/shadow; "
        "echo KEY=bi-mat > /opt/app/.env; chmod 644 /opt/app/.env; "
        "touch /opt/app/log; chmod 666 /opt/app/log"
    )
    assert bad["Accounts other than root have UID 0: x"] == "FAIL"
    assert bad["Accounts without a password: x"] == "FAIL"
    assert bad["Every account can read these secret files: /opt/app/.env"] == "FAIL"
    assert bad["Every account can change: /opt/app/log"] == "WARN"
    assert "bi-mat" not in str(bad)

    good = server_check("echo KEY=bi-mat > /opt/app/.env; chmod 600 /opt/app/.env")
    assert good["Only root has UID 0"] == "OK"
    assert good[".env files and keys in /opt/app are not open to every account"] == "OK"
    assert not any("can change: " in text for text in good)
