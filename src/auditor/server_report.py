"""Đọc kết quả của script kiểm tra máy chủ.

Script chỉ đọc cấu hình và do quản trị viên tự chạy trên máy chủ. Auditor không kết nối tới máy chủ.

Mỗi dòng kết quả bắt đầu bằng [OK], [WARN] hoặc [FAIL], nằm trong một mục `== 3. SSH ==`, và
file phải kết thúc bằng dòng tổng kết `FAIL: 0   WARN: 13   OK: 51`.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from auditor.models import Finding, Group, RunState, Severity, ToolRun

TOOL = "Kiểm tra máy chủ"
MAX_BYTES = 2_000_000
MAX_AGE = timedelta(days=30)
SEVERITY = {"FAIL": Severity.HIGH, "WARN": Severity.MEDIUM}
LINE = re.compile(r"^\[(OK|WARN|FAIL)\]\s+(.+)$")
SECTION = re.compile(r"^== (?:\d+\. )?(.+?) ==$")
TOTAL = re.compile(r"^FAIL: (\d+)\s+WARN: (\d+)\s+OK: (\d+)$", re.MULTILINE)
MADE_AT = re.compile(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}) UTC")
ADDRESS = re.compile(
    r"(?<![\w.:])(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]*:[0-9a-fA-F:]*:[0-9a-fA-F:.]*)"
)


class ServerReportError(Exception):
    pass


@dataclass
class ServerReport:
    made_at: datetime
    results: list[tuple[str, str, str]]
    skipped: list[str]


def _mask(match: re.Match[str]) -> str:
    text = match[0].rstrip(":.") if not match[0].endswith("::") else match[0]
    try:
        address = ipaddress.ip_address(text)
    except ValueError:  # Giờ, địa chỉ MAC hoặc chữ khác có dấu hai chấm
        return match[0]
    if address.is_unspecified or address.is_loopback:
        return match[0]
    return "[IP]" + match[0][len(text) :]


def _ascii(text: str) -> str:
    """Bỏ dấu tiếng Việt, để mã của hai cảnh báo khác nhau không bị trùng."""
    plain = unicodedata.normalize("NFD", text.lower().replace("đ", "d"))
    return plain.encode("ascii", "ignore").decode()


def load(path: Path) -> ServerReport:
    try:
        with path.open("rb") as file:
            text = file.read(MAX_BYTES).decode("utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise ServerReportError(f"Không đọc được {path}: {error}") from error
    return parse(text)


def parse(text: str) -> ServerReport:
    made = MADE_AT.search(text.partition("\n")[0])
    if not made:
        raise ServerReportError("File kết quả máy chủ không có ngày giờ UTC ở dòng đầu.")
    section, results, skipped = "", [], []
    for raw in text.splitlines():
        line = raw.strip()
        if match := SECTION.match(line):
            section = match[1]
        elif match := LINE.match(line):
            results.append((match[1], section, ADDRESS.sub(_mask, match[2])))
        elif line.startswith("Skipped"):
            skipped.append(section)
    counted = Counter(state for state, _, _ in results)
    total = TOTAL.search(text)
    # File bị cắt giữa chừng thì phần còn thiếu không được coi là đã kiểm tra.
    if not total or [int(n) for n in total.groups()] != [
        counted[state] for state in ("FAIL", "WARN", "OK")
    ]:
        raise ServerReportError("File kết quả máy chủ không đầy đủ, hãy chạy lại script.")
    made_at = datetime.strptime(made[1], "%Y-%m-%d %H:%M").replace(tzinfo=UTC)
    return ServerReport(made_at, results, skipped)


def check(report: ServerReport, now: datetime) -> tuple[ToolRun, list[Finding]]:
    findings = []
    for state, section, text in dict.fromkeys(report.results):
        if state == "OK":
            continue
        slug = re.sub(r"[^a-z0-9]+", "-", _ascii(text)).strip("-")[:60]
        findings.append(
            Finding(
                tools=[TOOL],
                rule=f"server/{slug}",
                title=section,
                message=text,
                severity=SEVERITY[state],
                group=Group.INFRASTRUCTURE,
            )
        )
    good = sum(state == "OK" for state, _, _ in report.results)
    note = f"Chạy ngày {report.made_at:%d/%m/%Y}, {good} mục đạt"
    if report.skipped:
        note += f". Script bỏ qua: {', '.join(report.skipped)}"
    state = RunState.DONE
    if now - report.made_at > MAX_AGE:
        state, note = RunState.FAILED, note + ". Kết quả đã quá 30 ngày, hãy chạy lại script"
    return ToolRun(tool=TOOL, state=state, note=note, count=len(findings)), findings
