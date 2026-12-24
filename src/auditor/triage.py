"""Hạ mức những cảnh báo mà ngữ cảnh cho thấy ít nguy hiểm. Không xóa cảnh báo nào."""

from __future__ import annotations

import re
from pathlib import Path

from auditor.constant_sql import ConstantSql
from auditor.models import Finding, Severity

TEST_DIRS = {"test", "tests", "__tests__", "testdata"}
TEST_FILE = re.compile(r"(test_.*|.*_test|conftest)\.\w+|.*\.(test|spec)\.\w+")
# Rule dựa vào độ ngẫu nhiên của chuỗi, thường trúng khóa giả trong test.
GUESSED_SECRET = "secret/generic-api-key"  # noqa: S105 - tên rule


def is_test(path: str) -> bool:
    *folders, name = path.split("/")
    return bool(TEST_DIRS.intersection(folders) or TEST_FILE.fullmatch(name))


def triage(findings: list[Finding], root: Path) -> None:
    sql = ConstantSql(root)
    for finding in findings:
        if not finding.line:
            continue
        if finding.rule.startswith("secret/"):
            # Khóa đúng định dạng của một nhà cung cấp vẫn là High, dù nằm trong test.
            if finding.rule == GUESSED_SECRET and is_test(finding.path):
                _lower(finding, Severity.MEDIUM, "Nằm trong code test nên có thể là khóa giả.")
        elif is_test(finding.path):
            _lower(finding, Severity.LOW, "Nằm trong code test, không chạy trên production.")
        elif "CWE-89" in finding.cwe and sql.check(finding.path, finding.line, finding.end_line):
            _lower(
                finding,
                Severity.LOW,
                "Câu SQL này chỉ ghép từ hằng số trong code, không ghép dữ liệu người dùng.",
            )


def _lower(finding: Finding, severity: Severity, reason: str) -> None:
    if finding.severity.rank < severity.rank:
        finding.message += f" Đã hạ từ {finding.severity.value.capitalize()}: {reason}"
        finding.severity = severity
