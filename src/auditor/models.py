"""The common format of every finding and result, whichever tool produced it."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, Field


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def rank(self) -> int:
        """0 is the most severe."""
        return list(Severity).index(self)

    def lowered(self) -> Severity:
        order = list(Severity)
        return order[min(self.rank + 1, len(order) - 1)]


class Group(StrEnum):
    """The five scored groups of the report."""

    QUALITY = "quality"
    SECURITY = "security"
    WORKFLOW = "workflow"
    PERFORMANCE = "performance"
    INFRASTRUCTURE = "infrastructure"


class Status(StrEnum):
    CONFIRMED = "confirmed"
    SUSPECTED = "suspected"
    FALSE_POSITIVE = "false_positive"


class AiReview(BaseModel):
    """The AI's opinion. It never replaces or deletes the tool's finding."""

    verdict: Status
    reason: str
    fix: str
    model: str


class ReviewState(StrEnum):
    PENDING = "pending"
    CONFIRMED = "confirmed"
    OUTDATED = "outdated"


class Review(BaseModel):
    """A judgement from the reviewed list, see `reviews.py`."""

    state: ReviewState
    reason: str
    assessed_by: str
    confirmed_by: str = ""


class Finding(BaseModel):
    tools: list[str]
    rule: str
    title: str
    message: str
    severity: Severity
    group: Group
    status: Status = Status.SUSPECTED
    path: str = ""
    line: int = 0
    end_line: int = 0
    cwe: list[str] = Field(default_factory=list)
    fix: str = ""
    reference: str = ""
    evidence: str = ""
    fingerprint: str = ""
    file_hash: str = ""
    ai: AiReview | None = None
    review: Review | None = None

    @property
    def effective_status(self) -> Status:
        return self.ai.verdict if self.ai else self.status

    @property
    def set_aside(self) -> bool:
        """Moved to its own section of the report. High and Critical stay in the main list."""
        return (
            self.review is not None
            and self.review.state is not ReviewState.OUTDATED
            and self.severity.rank >= Severity.MEDIUM.rank
        )


class RunState(StrEnum):
    DONE = "done"
    FAILED = "failed"
    SKIPPED = "skipped"


class ToolRun(BaseModel):
    tool: str
    state: RunState
    note: str = ""
    seconds: float = 0
    count: int = 0


class Coverage(BaseModel):
    """One row of the table of what was and was not checked."""

    name: str
    group: Group
    checked: bool
    note: str = ""


class GitState(BaseModel):
    """`behind` is None when there is no main branch to compare with."""

    commit: str
    branch: str = ""
    base: str = ""
    ahead: int = 0
    behind: int | None = None


class Project(BaseModel):
    name: str
    source: str
    languages: dict[str, int] = Field(default_factory=dict)
    frameworks: list[str] = Field(default_factory=list)
    databases: list[str] = Field(default_factory=list)
    manifests: list[str] = Field(default_factory=list)
    unpinned_manifests: list[str] = Field(default_factory=list)
    dockerfiles: list[str] = Field(default_factory=list)
    nginx_configs: list[str] = Field(default_factory=list)
    systemd_units: list[str] = Field(default_factory=list)
    openapi_files: list[str] = Field(default_factory=list)
    has_git_history: bool = False
    git: GitState | None = None
    file_count: int = 0
    notes: list[str] = Field(default_factory=list)


class GroupScore(BaseModel):
    group: Group
    weight: int
    score: int | None
    note: str = ""


class Gate(StrEnum):
    BLOCKED = "blocked"
    NEEDS_REVIEW = "needs_review"
    NO_BLOCKER = "no_blocker"


class AuditResult(BaseModel):
    auditor_version: str
    started_at: datetime
    finished_at: datetime
    sandbox_runtime: str
    project: Project
    runs: list[ToolRun]
    coverage: list[Coverage]
    findings: list[Finding]
    scores: list[GroupScore]
    gate: Gate
    gate_reasons: list[str]
    ai_note: str
