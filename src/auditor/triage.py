"""Lowers findings that context shows to be less dangerous. Never deletes one."""

from __future__ import annotations

import re
from pathlib import Path

from auditor.constant_sql import ConstantSql
from auditor.i18n import t
from auditor.models import Finding, Severity

TEST_DIRS = {"test", "tests", "__tests__", "testdata"}
TEST_FILE = re.compile(r"(test_.*|.*_test|conftest)\.\w+|.*\.(test|spec)\.\w+")
# This rule relies on how random a string looks, and often matches fake keys in tests.
GUESSED_SECRET = "secret/generic-api-key"  # noqa: S105 - a rule name


def is_test(path: str) -> bool:
    *folders, name = path.split("/")
    return bool(TEST_DIRS.intersection(folders) or TEST_FILE.fullmatch(name))


def triage(findings: list[Finding], root: Path) -> None:
    sql = ConstantSql(root)
    for finding in findings:
        if not finding.line:
            continue
        if finding.rule.startswith("secret/"):
            # A key in the exact format of a provider stays High, even in a test.
            if finding.rule == GUESSED_SECRET and is_test(finding.path):
                _lower(finding, Severity.MEDIUM, t("It is in test code, so it may be a fake key."))
        elif is_test(finding.path):
            _lower(
                finding, Severity.LOW, t("It is in test code, which does not run in production.")
            )
        elif "CWE-89" in finding.cwe and sql.check(finding.path, finding.line, finding.end_line):
            _lower(
                finding,
                Severity.LOW,
                t("This SQL is built only from constants in the code, without user data."),
            )


def _lower(finding: Finding, severity: Severity, reason: str) -> None:
    if finding.severity.rank < severity.rank:
        old = finding.severity.value.capitalize()
        finding.message += " " + t("Lowered from {severity}: {reason}", severity=old, reason=reason)
        finding.severity = severity
