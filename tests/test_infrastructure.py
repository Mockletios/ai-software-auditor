"""systemd files and the output of the server check."""

from datetime import timedelta

import pytest

from auditor import server_report, systemd
from auditor.models import Project, RunState, Severity

UNIT = """[Unit]
Description=Send emails
[Service]
# User=root
{user}
ExecStart=/opt/app/run
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
"""
REPORT = """audit - 2026-12-24 03:49 UTC

== 3. SSH ==
[OK]   PermitRootLogin = no
       Last login 203.0.113.9
[WARN] X11Forwarding yes

== 4. Firewall ==
[FAIL] 5432 open to 203.0.113.9

== 12. Packages ==
       Skipped. Run again with --deps

== Summary ==
FAIL: 1   WARN: 1   OK: 1
"""


@pytest.mark.parametrize("user", ["User=root", "", "User=0", "User="])
def test_root_service_is_found(user):
    found = systemd.read_unit("a.service", UNIT.format(user=user))
    assert [item.rule for item in found] == ["systemd/root"]


@pytest.mark.parametrize("user", ["User=web", "DynamicUser=yes"])
def test_service_with_its_own_user_is_fine(user):
    assert systemd.read_unit("a.service", UNIT.format(user=user)) == []


def test_missing_guards_are_listed():
    text = "[Service]\nUser=web\nExecStart=/x\nPrivateTmp=no\nProtectSystem=strict\n"
    (finding,) = systemd.read_unit("a.service", text)
    assert "NoNewPrivileges, PrivateTmp." in finding.message
    assert "ProtectSystem" not in finding.message


def test_unreadable_unit_is_not_counted_as_checked(tmp_path):
    project = Project(name="p", source="p", systemd_units=["gone.service"])
    assert systemd.check(project, tmp_path)[0].state is RunState.FAILED


def test_server_report_becomes_findings_without_addresses():
    report = server_report.parse(REPORT)
    run, found = server_report.check(report, report.made_at + timedelta(days=1))
    assert run.state is RunState.DONE and "Packages" in run.note
    assert [(item.severity, item.title) for item in found] == [
        (Severity.MEDIUM, "SSH"),
        (Severity.HIGH, "Firewall"),
    ]
    assert "203.0.113.9" not in "".join(item.model_dump_json() for item in found) + run.note


def test_old_server_report_is_not_counted_as_checked():
    report = server_report.parse(REPORT)
    run, _ = server_report.check(report, report.made_at + timedelta(days=31))
    assert run.state is RunState.FAILED


@pytest.mark.parametrize(
    "text", [REPORT[:150], REPORT.replace("[WARN] X11Forwarding yes\n", ""), "not a report"]
)
def test_incomplete_server_report_is_refused(text):
    with pytest.raises(server_report.ServerReportError):
        server_report.parse(text)


@pytest.mark.parametrize(
    ("text", "shown"),
    [
        ("[FAIL] 5432 open to 2001:db8::7", "5432 open to [IP]"),
        ("[FAIL] 5432 listens on 203.0.113.9:5432", "5432 listens on [IP]:5432"),
        ("[FAIL] listens on [::]:22 since 12:30:45", "listens on [::]:22 since 12:30:45"),
        ("[FAIL] listens on 0.0.0.0:22", "listens on 0.0.0.0:22"),
    ],
)
def test_addresses_are_masked(text, shown):
    report = server_report.parse(REPORT.replace("[FAIL] 5432 open to 203.0.113.9", text))
    assert report.results[-1][2] == shown
