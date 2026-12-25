"""Merges duplicates between tools and gives each finding a stable id."""

from __future__ import annotations

import hashlib
import re
from collections import Counter

from auditor.i18n import t
from auditor.models import Finding, Group
from auditor.redact import MASK


def merge(findings: list[Finding]) -> list[Finding]:
    merged: list[Finding] = []
    by_place: dict[tuple[str, int, Group], list[Finding]] = {}
    by_file: dict[str, list[Finding]] = {}
    for finding in sorted(findings, key=_order):
        if not finding.line:
            merged.append(finding)
            continue
        place = by_place.setdefault((finding.path, finding.line, finding.group), [])
        twin = next((other for other in place if _same_problem(finding, other)), None)
        in_file = by_file.setdefault(finding.path, [])
        twin = twin or next((other for other in in_file if _inside(finding, other)), None)
        if twin:
            _absorb(twin, finding)
        else:
            place.append(finding)
            in_file.append(finding)
            merged.append(finding)
    return in_order(merged)


def in_order(findings: list[Finding]) -> list[Finding]:
    """Most severe first, then by file and line."""
    return sorted(findings, key=_order)


def _order(finding: Finding) -> tuple:
    return (finding.severity.rank, finding.path, finding.line, not finding.cwe, finding.rule)


def _same_problem(left: Finding, right: Finding) -> bool:
    if left.rule == right.rule:
        return True
    if left.group is Group.SECURITY:
        # If a tool gives no CWE, two security findings on one line count as the same problem.
        return not left.cwe or not right.cwe or bool(set(left.cwe) & set(right.cwe))
    return False


def _inside(finding: Finding, other: Finding) -> bool:
    """Another tool reports the same kind of problem inside code that already has a finding."""
    return (
        other.line <= finding.line <= other.end_line
        and finding.group is other.group
        and not set(finding.tools) & set(other.tools)
        and bool(set(finding.cwe) & set(other.cwe))
    )


def _absorb(kept: Finding, extra: Finding) -> None:
    kept.tools = sorted({*kept.tools, *extra.tools})
    kept.cwe = sorted({*kept.cwe, *extra.cwe})
    kept.end_line = max(kept.end_line, extra.end_line)
    kept.fix = kept.fix or extra.fix
    kept.reference = kept.reference or extra.reference
    if extra.rule != kept.rule and extra.rule not in kept.message:
        kept.message += " " + t("(Same as {rule}.)", rule=extra.rule)


def add_fingerprints(findings: list[Finding]) -> None:
    """The id does not depend on the line number, so it stays the same when code moves."""
    seen: Counter[str] = Counter()
    for finding in findings:
        code = next(
            (
                text.split("|", 1)[1]
                for text in finding.evidence.splitlines()
                if finding.line and re.match(rf"\s*{finding.line} \|", text)
            ),
            "",
        )
        # Ids made by version 0.7.0 used this mask, and reviewed lists refer to those ids.
        code = code.replace(MASK, "[\u0110\u00c3 CHE]")
        base = "\0".join((finding.rule, finding.path, " ".join(code.split())))
        seen[base] += 1
        digest = hashlib.sha256(f"{base}\0{seen[base]}".encode()).hexdigest()
        finding.fingerprint = digest[:16]
