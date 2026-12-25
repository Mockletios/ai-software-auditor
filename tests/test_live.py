"""Profiles, and turning results into findings, without Docker."""

from pathlib import Path

import pytest

from auditor.live import checks, profile
from auditor.models import Project, RunState, Severity, Status, ToolRun
from auditor.pipeline import build_coverage

ROOT = Path(__file__).parents[1]
LOG = """INFO: started
Traceback (most recent call last):
  File "/usr/lib/python3/site-packages/web.py", line 5, in run
  File "/src/app/orders.py", line 42, in read
    return int(text)
  File "/usr/lib/python3/json.py", line 9, in loads
ValueError: guest@example.com is invalid
Traceback (most recent call last):
  File "/usr/lib/python3/site-packages/web.py", line 5, in run
KeyError: 'x'
"""


def test_shipped_profile_loads():
    loaded = profile.load(ROOT / "samples/live-shop/profile")
    assert loaded.file(loaded.app.dockerfile).is_file()
    assert "@sha256:" in loaded.file(loaded.app.dockerfile).read_text("utf-8")


@pytest.mark.parametrize(
    ("old", "new"), [("@sha256:", ":"), ("port = 8000", "port = 0"), ("ready", "raedy")]
)
def test_bad_profile_is_refused(tmp_path, old, new):
    text = (ROOT / "samples/live-shop/profile/profile.toml").read_text("utf-8")
    (tmp_path / "profile.toml").write_text(text.replace(old, new), encoding="utf-8")
    with pytest.raises(profile.ProfileError):
        profile.load(tmp_path)


def test_open_route_is_worse_than_a_late_refusal():
    problems = [
        {"role": "anonymous", "route": "GET /reports", "status": 200},
        {"role": "user", "route": "POST /admin", "status": 422},
    ]
    opened, late = checks.access_findings({"problems": problems})
    assert (opened.severity, opened.status) == (Severity.HIGH, Status.CONFIRMED)
    assert (late.severity, late.status) == (Severity.MEDIUM, Status.SUSPECTED)


def test_only_broken_rules_become_findings():
    rule = {"title": "T", "severity": "critical", "cwe": "", "group": "workflow", "fix": ""}
    results = [
        rule | {"id": state, "state": state, "detail": ""}
        for state in ("passed", "failed", "error")
    ]
    assert [item.rule for item in checks.rule_findings(results, "x")] == ["rule/failed"]


def test_crash_points_to_project_code_without_copying_data():
    (finding,) = checks.fuzz_findings({"GET /orders": {"500": 3}}, LOG)
    assert (finding.rule, finding.path, finding.line) == ("fuzz/ValueError", "app/orders.py", 42)
    assert "khach@example.com" not in finding.model_dump_json()


def test_server_error_without_traceback_is_still_reported():
    (finding,) = checks.fuzz_findings({"GET /a": {"500": 1}, "GET /b": {"503": 1}}, "")
    assert "GET /a" in finding.message and "GET /b" not in finding.message


def coverage(**states):
    static = ["Ruff", "ESLint", "Semgrep", "Gitleaks", "Trivy"]
    runs = [ToolRun(tool=tool, state=RunState.DONE) for tool in static]
    runs += [ToolRun(tool=tool, state=state) for tool, state in states.items()]
    return {item.name: item for item in build_coverage(Project(name="p", source="p"), runs)}


def test_live_checks_count_only_when_they_finished():
    login = "Login and access control in the running app"
    assert "--profile" in coverage()[login].note
    done, failed = RunState.DONE, RunState.FAILED
    rest = {checks.BROWSER: done, checks.FUZZ: done}
    assert coverage(**{checks.ACCESS: done, checks.RULES: done}, **rest)[login].checked
    assert not coverage(**{checks.ACCESS: done, checks.RULES: failed}, **rest)[login].checked


def load_report(**changes):
    metrics = {
        "http_req_duration": {"p(95)": 20},
        "http_req_failed": {"value": 0},
        "audit_lost_writes": {"count": 0},
    }
    recovery = changes.pop("recovery", 0.5)
    return {"metrics": metrics | changes, "recovery": recovery}


@pytest.mark.parametrize(
    ("changes", "rule"),
    [
        ({}, None),
        ({"audit_lost_writes": {"count": 1}}, "load/lost-writes"),
        ({"http_req_failed": {"value": 0.2}}, "load/errors"),
        ({"http_req_duration": {"p(95)": 5000}}, "load/slow"),
        ({"recovery": None}, "load/recovery"),
    ],
)
def test_load_result_is_judged_by_the_profile(changes, rule):
    found = checks.load_findings(load_report(**changes), profile.Load())
    assert [item.rule for item in found] == ([rule] if rule else [])


def test_zap_notes_are_not_findings_and_queries_are_dropped():
    alert = {
        "alertRef": "1", "name": "XSS", "desc": "<p>Bad &amp; broken</p>",
        "solution": "<p>Fix it</p>",
        "cweid": "79", "riskcode": "3",
        "instances": [{"method": "GET", "uri": "http://app:1/a?token=abc"}],
    }  # fmt: skip
    (finding,) = checks.zap_findings([alert, alert | {"riskcode": "0"}], "http://app:1")
    assert (finding.severity, finding.cwe) == (Severity.HIGH, ["CWE-79"])
    assert finding.message == "Bad & broken Seen at: GET /a."


def test_load_has_a_ceiling():
    with pytest.raises(ValueError):
        profile.Load(users=5000)
