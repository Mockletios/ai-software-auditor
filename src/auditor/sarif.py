"""Xuất SARIF 2.1.0 để dùng chung với GitHub, VS Code và các công cụ khác."""

from __future__ import annotations

from auditor.models import AuditResult, ReviewState, Severity, Status
from auditor.redact import redact_text

LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}


def to_sarif(result: AuditResult) -> dict:
    rules = {}
    results = []
    for finding in result.findings:
        rules.setdefault(
            finding.rule,
            {"id": finding.rule, "shortDescription": {"text": finding.title}}
            | ({"helpUri": finding.reference} if finding.reference.startswith("http") else {}),
        )
        item: dict = {
            "ruleId": finding.rule,
            "level": LEVEL[finding.severity],
            "message": {"text": redact_text(finding.message) or finding.title},
            "partialFingerprints": {"auditor/v1": finding.fingerprint},
            "properties": {
                "severity": finding.severity.value,
                "status": finding.effective_status.value,
                "tools": finding.tools,
                "cwe": finding.cwe,
            },
        }
        if finding.path:
            location: dict = {"artifactLocation": {"uri": finding.path}}
            if finding.line:
                end = max(finding.line, finding.end_line)
                location["region"] = {"startLine": finding.line, "endLine": end}
            item["locations"] = [{"physicalLocation": location}]
        if finding.effective_status is Status.FALSE_POSITIVE:
            item["suppressions"] = [
                {
                    "kind": "external",
                    "status": "underReview",
                    "justification": finding.ai.reason if finding.ai else "",
                }
            ]
        elif finding.review and finding.set_aside:
            confirmed = finding.review.state is ReviewState.CONFIRMED
            item["suppressions"] = [
                {
                    "kind": "external",
                    "status": "accepted" if confirmed else "underReview",
                    "justification": finding.review.reason,
                }
            ]
        results.append(item)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "security-audit",
                        "version": result.auditor_version,
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
