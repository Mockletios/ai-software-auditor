"""Danh sách cảnh báo đã xem xét, để lần quét sau tập trung vào cảnh báo mới.

Danh sách do người chạy auditor đưa vào, không bao giờ đọc từ source được audit. Nó không xóa cảnh
báo, không đổi điểm và không đổi cổng release.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from datetime import date
from pathlib import Path

from pydantic import BaseModel, Field, ValidationError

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
        raise ReviewError(f"Không đọc được danh sách đã xem xét {path}: {error}") from error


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
    # Git trên Windows có thể đổi ký tự xuống dòng, nội dung vẫn là một.
    content = file.read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(content).hexdigest()


def apply(findings: Iterable[Finding], reviews: ReviewList) -> None:
    entries = {entry.fingerprint: entry for entry in reviews.items}
    for finding in findings:
        entry = entries.get(finding.fingerprint)
        if not entry or (entry.rule, entry.path) != (finding.rule, finding.path):
            continue
        # Mã nhận dạng chỉ tính dòng có lỗi. File đổi thì lý do cũ có thể không còn đúng.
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
    """Ghi đánh giá mới, luôn ở trạng thái chờ xác nhận."""
    if reviews.project != result.project.name:
        raise ReviewError(
            f"Danh sách này của dự án {reviews.project}, không phải {result.project.name}."
        )
    if not reason.strip() or not by.strip():
        raise ReviewError("Cần có lý do và tên người đánh giá.")
    found = {finding.fingerprint: finding for finding in result.findings}
    entries = {entry.fingerprint: entry for entry in reviews.items}
    for fingerprint in fingerprints:
        finding = found.get(fingerprint)
        if not finding:
            raise ReviewError(f"Không có cảnh báo {fingerprint} trong kết quả này.")
        if not finding.file_hash:
            raise ReviewError(
                f"Cảnh báo {fingerprint} không gắn với file nào hiện có, không ghi được."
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
    """Người thật xác nhận. Không có mã nào thì xác nhận mọi mục đang chờ."""
    if not by.strip():
        raise ReviewError("Cần có tên người xác nhận.")
    unknown = set(fingerprints) - {entry.fingerprint for entry in reviews.items}
    if unknown:
        raise ReviewError("Không có trong danh sách: " + ", ".join(sorted(unknown)))
    count = 0
    for entry in reviews.items:
        if entry.confirmed_by or (fingerprints and entry.fingerprint not in fingerprints):
            continue
        entry.confirmed_by = by.strip()
        entry.confirmed_on = date.today()
        count += 1
    return count
