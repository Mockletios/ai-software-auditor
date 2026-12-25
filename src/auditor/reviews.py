"""List of reviewed findings, so that the next scan can focus on new ones.

The person who runs the auditor provides the list. It is never read from the audited source. It
does not delete findings, and does not change the score or the release gate.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from datetime import date
from pathlib import Path

from pydantic import BaseModel, Field, ValidationError

from auditor.i18n import t
from auditor.models import AuditResult, Finding, Review, ReviewState


class ReviewError(Exception):
    pass


class Entry(BaseModel):
    fingerprint: str = Field(min_length=1)
    rule: str
    path: str
    file_hash: str = Field(min_length=1)
    reason: str = Field(min_length=1)
    assessed_by: str = Field(min_length=1)
    assessed_on: date
    confirmed_by: str = ""
    confirmed_on: date | None = None


class ReviewList(BaseModel):
    project: str
    items: list[Entry] = Field(default_factory=list)


def load(path: Path) -> ReviewList:
    try:
        return ReviewList.model_validate_json(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValidationError) as error:
        message = t("Cannot read the reviewed list {path}: {error}", path=path, error=error)
        raise ReviewError(message) from error


def save(path: Path, reviews: ReviewList) -> None:
    reviews.items.sort(key=lambda entry: (entry.path, entry.rule, entry.fingerprint))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(reviews.model_dump_json(indent=2) + "\n", encoding="utf-8")


def add_file_hashes(findings: Iterable[Finding], root: Path) -> None:
    root = root.resolve()
    known: dict[str, str] = {}
    for finding in findings:
        if finding.path not in known:
            known[finding.path] = _file_hash(root, finding.path)
        finding.file_hash = known[finding.path]


def _file_hash(root: Path, path: str) -> str:
    file = (root / path).resolve()
    if not path or not file.is_relative_to(root) or not file.is_file():
        return ""
    # Git on Windows can change line endings, the content is still the same.
    content = file.read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(content).hexdigest()


def apply(findings: Iterable[Finding], reviews: ReviewList) -> None:
    entries = {entry.fingerprint: entry for entry in reviews.items}
    for finding in findings:
        entry = entries.get(finding.fingerprint)
        if not entry or (entry.rule, entry.path) != (finding.rule, finding.path):
            continue
        # The fingerprint covers only the reported line. In a changed file the reason may not hold.
        if entry.file_hash != finding.file_hash:
            state = ReviewState.OUTDATED
        elif entry.confirmed_by:
            state = ReviewState.CONFIRMED
        else:
            state = ReviewState.PENDING
        finding.review = Review(
            state=state,
            reason=entry.reason,
            assessed_by=entry.assessed_by,
            confirmed_by=entry.confirmed_by,
        )


def add(
    reviews: ReviewList, result: AuditResult, fingerprints: list[str], *, reason: str, by: str
) -> None:
    """Record a new judgement, always waiting for confirmation."""
    if reviews.project != result.project.name:
        raise ReviewError(
            t(
                "This list belongs to {other}, not {name}.",
                other=reviews.project,
                name=result.project.name,
            )
        )
    if not reason.strip() or not by.strip():
        raise ReviewError(t("A reason and the reviewer's name are required."))
    found = {finding.fingerprint: finding for finding in result.findings}
    entries = {entry.fingerprint: entry for entry in reviews.items}
    for fingerprint in fingerprints:
        finding = found.get(fingerprint)
        if not finding:
            raise ReviewError(t("This result has no finding {id}.", id=fingerprint))
        if not finding.file_hash:
            raise ReviewError(
                t(
                    "Finding {id} is not tied to an existing file, so it cannot be recorded.",
                    id=fingerprint,
                )
            )
        entries[fingerprint] = Entry(
            fingerprint=fingerprint,
            rule=finding.rule,
            path=finding.path,
            file_hash=finding.file_hash,
            reason=reason.strip(),
            assessed_by=by.strip(),
            assessed_on=date.today(),
        )
    reviews.items = list(entries.values())


def confirm(reviews: ReviewList, fingerprints: list[str], *, by: str) -> int:
    """A person confirms. Without ids, every waiting entry is confirmed."""
    if not by.strip():
        raise ReviewError(t("The name of the person who confirms is required."))
    unknown = set(fingerprints) - {entry.fingerprint for entry in reviews.items}
    if unknown:
        raise ReviewError(t("Not in the list: {ids}", ids=", ".join(sorted(unknown))))
    count = 0
    for entry in reviews.items:
        if entry.confirmed_by or (fingerprints and entry.fingerprint not in fingerprints):
            continue
        entry.confirmed_by = by.strip()
        entry.confirmed_on = date.today()
        count += 1
    return count
