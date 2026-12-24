"""Xuất báo cáo HTML một file, mở được khi không có mạng."""

from __future__ import annotations

from jinja2 import Environment, PackageLoader, select_autoescape

from auditor.models import (
    AuditResult,
    Finding,
    Gate,
    Group,
    ReviewState,
    RunState,
    Severity,
    Status,
)

GATE_LABEL = {
    Gate.BLOCKED: "Chưa được release",
    Gate.NEEDS_REVIEW: "Cần người xem trước khi release",
    Gate.NO_BLOCKER: "Không thấy lỗi chặn release",
}
GROUP_LABEL = {
    Group.QUALITY: "Chất lượng code",
    Group.SECURITY: "Bảo mật",
    Group.WORKFLOW: "Nghiệp vụ và workflow",
    Group.PERFORMANCE: "Hiệu năng và chịu tải",
    Group.INFRASTRUCTURE: "Hạ tầng và triển khai",
}
STATUS_LABEL = {
    Status.CONFIRMED: "Đã xác nhận",
    Status.SUSPECTED: "Nghi ngờ",
    Status.FALSE_POSITIVE: "AI cho là báo sai",
}
REVIEW_LABEL = {
    ReviewState.PENDING: "Đã đánh giá, chờ xác nhận",
    ReviewState.CONFIRMED: "Đã xem xét",
    ReviewState.OUTDATED: "File đã đổi từ lần đánh giá trước, cần xem lại",
}
STATE_LABEL = {
    RunState.DONE: "Đã chạy",
    RunState.FAILED: "Lỗi",
    RunState.SKIPPED: "Không áp dụng",
}
MAX_PER_SEVERITY = 300
MAX_PLACES = 20


def _safe_url(url: str) -> str:
    return url if url.startswith(("https://", "http://")) else ""


def render(result: AuditResult) -> str:
    env = Environment(
        loader=PackageLoader("auditor"),
        autoescape=select_autoescape(default=True, default_for_string=True),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters["safe_url"] = _safe_url
    active: dict[Severity, list[Finding]] = {severity: [] for severity in Severity}
    dismissed = []
    reviewed: dict[ReviewState, list[Finding]] = {state: [] for state in ReviewState}
    for finding in result.findings:
        if finding.effective_status is Status.FALSE_POSITIVE:
            dismissed.append(finding)
        elif finding.review and finding.set_aside:
            reviewed[finding.review.state].append(finding)
        else:
            active[finding.severity].append(finding)
    low: dict[str, list[Finding]] = {}
    for finding in active[Severity.LOW]:
        low.setdefault(finding.rule, []).append(finding)
    return env.get_template("report.html").render(
        result=result,
        project=result.project,
        active=active,
        low=sorted(low.values(), key=len, reverse=True),
        places=MAX_PLACES,
        dismissed=dismissed,
        pending=reviewed[ReviewState.PENDING],
        confirmed=reviewed[ReviewState.CONFIRMED],
        limit=MAX_PER_SEVERITY,
        gate_label=GATE_LABEL,
        group_label=GROUP_LABEL,
        status_label=STATUS_LABEL,
        state_label=STATE_LABEL,
        review_label=REVIEW_LABEL,
        started=result.started_at.astimezone().strftime("%d/%m/%Y %H:%M"),
    )
