"""The interface shared by all scanners."""

from __future__ import annotations

import json
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any

from auditor.i18n import t
from auditor.models import Finding, Project
from auditor.sandbox import SOURCE_MOUNT, Output


class ToolError(Exception):
    """The tool failed or returned data that cannot be read."""


@dataclass(frozen=True)
class Command:
    args: list[str]
    workdir: str = "/tmp"  # noqa: S108 - a path in the container
    ok_codes: tuple[int, ...] = (0,)


class Adapter(ABC):
    name: str

    @abstractmethod
    def commands(self, project: Project) -> list[Command]:
        """Commands to run. An empty list means the tool does not apply to this project."""

    @abstractmethod
    def parse(self, output: Output) -> list[Finding]:
        """Convert the tool's output to the common format."""

    def combine(self, findings: list[Finding]) -> list[Finding]:
        """Combine the results of several commands. Keeps them as they are by default."""
        return findings


def load_json(output: Output) -> Any:
    try:
        return json.loads(output.stdout)
    except json.JSONDecodeError as error:
        detail = output.stderr.strip()[-300:] or t("no message")
        raise ToolError(t("The output is not valid JSON ({detail})", detail=detail)) from error


def relative(path: str) -> str:
    return path.removeprefix(f"{SOURCE_MOUNT}/").removeprefix("./")
