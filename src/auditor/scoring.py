"""Conventional scores and the release gate."""

from __future__ import annotations

from collections.abc import Sequence

from auditor.i18n import t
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
# (points per finding, maximum). The cap keeps hundreds of small findings from hiding a serious one.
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
        note = "" if len(checked) == len(items) else t("Only partly checked")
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
    # Results for outdated code say nothing about the coming release, so this reason goes first.
    reasons = [outdated] if outdated else []
    critical = [finding for finding in findings if finding.severity is Severity.CRITICAL]
    # A finding confirmed by a tool blocks the release even if AI calls it a false positive.
    confirmed = [
        finding
        for finding in critical
        if Status.CONFIRMED in (finding.status, finding.effective_status)
    ]
    if confirmed:
        text = t("{count} confirmed Critical findings.", count=len(confirmed))
        return Gate.BLOCKED, [*reasons, text]
    if critical:
        reasons.append(t("{count} Critical findings need review.", count=len(critical)))
    # Includes findings that AI dismissed: audited code can try to fool the AI.
    high = sum(finding.severity is Severity.HIGH for finding in findings)
    if high:
        reasons.append(t("{count} High findings need review.", count=high))
    failed = [t(run.tool) for run in runs if run.state is RunState.FAILED]
    if failed:
        reasons.append(
            t("Results are incomplete, these tools failed: {tools}.", tools=", ".join(failed))
        )
    if unpinned:
        reasons.append(t("Dependencies could not be checked because versions are not pinned."))
    if reasons:
        return Gate.NEEDS_REVIEW, reasons
    return Gate.NO_BLOCKER, [t("No Critical or High findings in the parts that were checked.")]
