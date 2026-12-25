"""Exports the report as one HTML file that opens without network."""

from __future__ import annotations

from jinja2 import Environment, PackageLoader, select_autoescape

from auditor import i18n
from auditor.i18n import mark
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
    Gate.BLOCKED: mark("Do not release"),
    Gate.NEEDS_REVIEW: mark("Needs review before release"),
    Gate.NO_BLOCKER: mark("Nothing found that blocks the release"),
}
GROUP_LABEL = {
    Group.QUALITY: mark("Code quality"),
    Group.SECURITY: mark("Security"),
    Group.WORKFLOW: mark("Business rules and workflows"),
    Group.PERFORMANCE: mark("Performance and load"),
    Group.INFRASTRUCTURE: mark("Infrastructure and deployment"),
}
STATUS_LABEL = {
    Status.CONFIRMED: mark("Confirmed"),
    Status.SUSPECTED: mark("Suspected"),
    Status.FALSE_POSITIVE: mark("False positive according to AI"),
}
REVIEW_LABEL = {
    ReviewState.PENDING: mark("Judged, waiting for confirmation"),
    ReviewState.CONFIRMED: mark("Reviewed"),
    ReviewState.OUTDATED: mark("The file changed since the last judgement, review it again"),
}
STATE_LABEL = {
    RunState.DONE: mark("Done"),
    RunState.FAILED: mark("Failed"),
    RunState.SKIPPED: mark("Not applicable"),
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
    env.filters["translate"] = i18n.t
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
        t=i18n.t,
        language=i18n.language,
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
        started=result.started_at.astimezone().strftime("%Y-%m-%d %H:%M"),
    )
