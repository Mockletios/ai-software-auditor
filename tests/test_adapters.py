"""Reading the output of the tools, with cases that once caused false alarms on real projects."""

import json

import pytest

from auditor.adapters.base import ToolError
from auditor.adapters.eslint import Eslint
from auditor.adapters.gitleaks import Gitleaks
from auditor.adapters.semgrep import Semgrep
from auditor.adapters.trivy import Trivy
from auditor.models import Severity, Status
from auditor.sandbox import Output


def output(data) -> Output:
    text = data if isinstance(data, str) else json.dumps(data)
    return Output(code=0, stdout=text, stderr="details", seconds=0)


def semgrep_item(category, **metadata):
    return {
        "check_id": "opt.semgrep-rules.python.x.some-rule",
        "path": "/src/a.py",
        "start": {"line": 1},
        "end": {"line": 2},
        "extra": {
            "severity": "ERROR",
            "message": "m",
            "metadata": {"category": category} | metadata,
        },
    }


def test_semgrep_drops_style_rules_and_reads_cwe():
    items = [semgrep_item("best-practice"), semgrep_item("security", cwe=["CWE-89: SQL"])]
    findings = Semgrep().parse(output({"results": items}))
    assert [(f.rule, f.path, f.cwe) for f in findings] == [
        ("python.x.some-rule", "a.py", ["CWE-89"])
    ]


def test_semgrep_lowers_unsure_findings_unless_impact_is_high():
    items = [
        semgrep_item("security", confidence="LOW", impact="LOW"),
        semgrep_item("security", confidence="LOW", impact="HIGH"),
    ]
    findings = Semgrep().parse(output({"results": items}))
    assert [f.severity for f in findings] == [Severity.MEDIUM, Severity.HIGH]


def test_eslint_ignores_notices_about_eslint_itself():
    messages = [
        {"ruleId": None, "message": "has no effect", "line": 1},
        {"ruleId": None, "fatal": True, "message": "Parsing error", "line": 2},
    ]
    findings = Eslint().parse(output([{"filePath": "/src/a.js", "messages": messages}]))
    assert [(f.rule, f.line) for f in findings] == [("eslint/syntax-error", 2)]


def test_trivy_groups_cves_by_package():
    cves = [
        {"VulnerabilityID": f"CVE-{i}", "PkgName": "x", "InstalledVersion": "1", "Severity": level}
        for i, level in enumerate(["LOW", "CRITICAL"])
    ]
    data = {"Results": [{"Target": "requirements.txt", "Vulnerabilities": cves}]}
    [finding] = Trivy().parse(output(data))
    assert finding.severity is Severity.CRITICAL
    assert finding.status is Status.CONFIRMED
    assert "CVE-0" in finding.evidence and "CVE-1" in finding.evidence


def test_gitleaks_reports_a_key_once_when_it_is_also_in_history():
    item = {"RuleID": "k", "Description": "d", "File": "a.py", "StartLine": 5, "EndLine": 5}
    tool = Gitleaks()
    found = tool.parse(output([item])) + tool.parse(output([item | {"Commit": "a" * 40}]))
    assert [f.line for f in tool.combine(found)] == [5]


def test_broken_output_is_an_error_not_a_clean_result():
    with pytest.raises(ToolError, match="details"):
        Trivy().parse(output("oops"))


def test_semgrep_does_not_rate_unlikely_or_audit_rules_high():
    unlikely = semgrep_item("security", likelihood="LOW", impact="MEDIUM")
    audit = semgrep_item("security", confidence="LOW", impact="HIGH")
    audit["check_id"] = "opt.semgrep-rules.python.lang.security.audit.some-rule"
    findings = Semgrep().parse(output({"results": [unlikely, audit]}))
    assert [f.severity for f in findings] == [Severity.MEDIUM, Severity.MEDIUM]
