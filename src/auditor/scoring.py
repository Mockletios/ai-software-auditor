"""Chấm điểm quy ước và điều kiện chặn release."""

from __future__ import annotations

from collections.abc import Sequence

from auditor.models import (
    Coverage,
    Finding,
    Gate,
    Group,
    GroupScore,
    RunState,
    Severity,
    Status,
    ToolRun,
)

WEIGHTS = {
    Group.QUALITY: 15,
    Group.SECURITY: 30,
    Group.WORKFLOW: 25,
    Group.PERFORMANCE: 20,
    Group.INFRASTRUCTURE: 10,
}
# (điểm trừ mỗi lỗi, mức trừ tối đa). Có trần để hàng trăm lỗi nhỏ không che mất lỗi nặng.
PENALTY = {
    Severity.CRITICAL: (40, 100),
    Severity.HIGH: (15, 60),
    Severity.MEDIUM: (4, 30),
    Severity.LOW: (0.5, 10),
}


def score(findings: list[Finding], coverage: list[Coverage]) -> list[GroupScore]:
    scores = []
    for group, weight in WEIGHTS.items():
        items = [item for item in coverage if item.group is group]
        checked = [item for item in items if item.checked]
        if not checked:
            scores.append(GroupScore(group=group, weight=weight, score=None))
            continue
        lost = 0.0
        for severity, (each, cap) in PENALTY.items():
            count = sum(
                finding.group is group
                and finding.severity is severity
                and finding.effective_status is not Status.FALSE_POSITIVE
                for finding in findings
            )
            lost += min(count * each, cap)
        note = "" if len(checked) == len(items) else "Mới kiểm tra một phần"
        scores.append(
            GroupScore(group=group, weight=weight, score=max(0, round(100 - lost)), note=note)
        )
    return scores


def gate(
    findings: list[Finding],
    runs: list[ToolRun],
    unpinned: Sequence[str] = (),
    outdated: str = "",
) -> tuple[Gate, list[str]]:
    # Kết quả của code cũ không nói gì về bản sắp release, nên đứng đầu các lý do.
    reasons = [outdated] if outdated else []
    critical = [finding for finding in findings if finding.severity is Severity.CRITICAL]
    # Lỗi do công cụ đã xác nhận vẫn chặn release, dù AI đánh giá là báo sai.
    confirmed = [
        finding
        for finding in critical
        if Status.CONFIRMED in (finding.status, finding.effective_status)
    ]
    if confirmed:
        return Gate.BLOCKED, [*reasons, f"Có {len(confirmed)} lỗi Critical đã xác nhận."]
    if critical:
        reasons.append(f"Có {len(critical)} lỗi Critical cần người xem.")
    # Tính cả lỗi AI cho là báo sai: code được audit có thể tìm cách đánh lừa AI.
    high = sum(finding.severity is Severity.HIGH for finding in findings)
    if high:
        reasons.append(f"Có {high} lỗi High cần người xem.")
    failed = [run.tool for run in runs if run.state is RunState.FAILED]
    if failed:
        reasons.append("Công cụ chạy lỗi nên kết quả thiếu: " + ", ".join(failed) + ".")
    if unpinned:
        reasons.append("Chưa tra được lỗ hổng thư viện vì thiếu phiên bản cố định.")
    if reasons:
        return Gate.NEEDS_REVIEW, reasons
    return Gate.NO_BLOCKER, ["Không tìm thấy lỗi Critical hay High trong phần đã kiểm tra."]
