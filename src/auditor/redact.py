"""Masks secrets before code goes into a report or to the AI."""

from __future__ import annotations

import re
from collections import defaultdict
from pathlib import Path

from auditor.models import Finding

MASK = "[REDACTED]"
MAX_LINE = 400
# A second safety net, for values that Gitleaks does not recognise.
ASSIGNMENT = re.compile(
    r"""(?ix)
    ( [\w.-]* (?: passw(?:or)?d | passwd | pwd | secret | token | api[_-]?key | private[_-]?key
      | access[_-]?key | credential ) [\w.-]* ["']? \s* (?: => | [:=] ) \s* )
    ( (["']) (?: (?!\3). ){4,} \3 | [^\s"',;(){}\[\]]{8,} (?![\w(.\[]) )
    """
)
URL_LOGIN = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://[^\s:/@]*:)[^\s@/]+(@)")
KNOWN = re.compile(
    r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\bgh[pousr]_\w{20,}|\bgithub_pat_\w{20,}|\bsk-[\w-]{20,}"
    r"|\bxox[abprs]-[\w-]{10,}|\bAIza[\w-]{30,}|\beyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]+"
)


def redact_text(text: str) -> str:
    text = KNOWN.sub(MASK, text)
    text = URL_LOGIN.sub(rf"\1{MASK}\2", text)
    return ASSIGNMENT.sub(lambda match: match[1] + MASK, text)


class Snippets:
    """Reads a few lines around a finding and hides every line where Gitleaks found a secret."""

    def __init__(self, root: Path, secrets: list[Finding]) -> None:
        self.root = root.resolve()
        self.hidden: dict[str, set[int]] = defaultdict(set)
        for finding in secrets:
            lines = range(finding.line, max(finding.line, finding.end_line) + 1)
            self.hidden[finding.path].update(lines)

    def read(self, path: str, line: int, end_line: int = 0, *, around: int = 2) -> str:
        if not path or line < 1:
            return ""
        file = (self.root / path).resolve()
        if not file.is_relative_to(self.root) or not file.is_file():
            return ""
        first = max(1, line - around)
        last = min(max(line, end_line), line + 20) + around
        shown = []
        with file.open(encoding="utf-8", errors="replace") as reader:
            for number, text in enumerate(reader, start=1):
                if number > last:
                    break
                if number < first:
                    continue
                if number in self.hidden[path]:
                    text = MASK
                shown.append(f"{number:>5} | {redact_text(text.rstrip())[:MAX_LINE]}")
        return "\n".join(shown)
