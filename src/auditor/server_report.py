"""Reads the output of the server check script.

The script only reads configuration, and an administrator runs it. The auditor never connects to a
server.

Each result line starts with [OK], [WARN] or [FAIL] under a heading like `== 3. SSH ==`, and the
file must end with a total such as `FAIL: 0   WARN: 13   OK: 51`.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from auditor.i18n import mark, t
from auditor.models import Finding, Group, RunState, Severity, ToolRun

TOOL = mark("Server check")
MAX_BYTES = 2_000_000
MAX_AGE = timedelta(days=30)
SEVERITY = {"FAIL": Severity.HIGH, "WARN": Severity.MEDIUM}
LINE = re.compile(r"^\[(OK|WARN|FAIL)\]\s+(.+)$")
SECTION = re.compile(r"^== (?:\d+\. )?(.+?) ==$")
TOTAL = re.compile(r"^FAIL: (\d+)\s+WARN: (\d+)\s+OK: (\d+)$", re.MULTILINE)
MADE_AT = re.compile(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}) UTC")
ADDRESS = re.compile(
    r"(?<![\w.:])(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]*:[0-9a-fA-F:]*:[0-9a-fA-F:.]*)"
)


# Headings and warnings of scripts/server_check.sh. The longer of two similar texts goes first.
SCRIPT_TEXTS = (
    mark("System updates"),
    mark("Accounts and sudo"),
    mark("SSH"),
    mark("Firewall and password guessing"),
    mark("Open ports"),
    mark("Services that run as root"),
    mark("Docker"),
    mark("File permissions of the app"),
    mark("Security updates are not installed"),
    mark("A reboot is needed to use the patched kernel or libraries"),
    mark("Accounts other than root have UID 0: {names}"),
    mark("Accounts without a password: {names}"),
    mark("There are sudo rules without a password (NOPASSWD)"),
    mark("SSH accepts passwords (PasswordAuthentication yes), keys only is safer"),
    mark(
        "Root can log in over SSH with a key (PermitRootLogin yes), another account with sudo "
        "is safer"
    ),
    mark("Root can log in over SSH with a password (PermitRootLogin yes)"),
    mark("SSH accepts empty passwords (PermitEmptyPasswords yes)"),
    mark("X11Forwarding is on, servers rarely need it"),
    mark("No firewall found on this machine, make sure that the hosting provider blocks ports"),
    mark("Nothing stops SSH password guessing (fail2ban is not running)"),
    mark("{name} (port {port}) listens on a public address, only the firewall blocks it"),
    mark("{name} (port {port}) listens on a public address"),
    mark("Added services that run as root: {names}"),
    mark("Containers with full control of this machine (privileged or docker.sock): {names}"),
    mark("Every account can read these secret files: {names}"),
    mark("Every account can change: {names}"),
)


class ServerReportError(Exception):
    pass


@dataclass
class ServerReport:
    made_at: datetime
    results: list[tuple[str, str, str]]
    skipped: list[str]


def _mask(match: re.Match[str]) -> str:
    text = match[0].rstrip(":.") if not match[0].endswith("::") else match[0]
    try:
        address = ipaddress.ip_address(text)
    except ValueError:  # A time, a MAC address or other text with colons
        return match[0]
    if address.is_unspecified or address.is_loopback:
        return match[0]
    return "[IP]" + match[0][len(text) :]


def _ascii(text: str) -> str:
    """Drop accents, so that two different messages never get the same id."""
    plain = unicodedata.normalize("NFD", text.lower().replace("\u0111", "d"))
    return plain.encode("ascii", "ignore").decode()


def show(text: str) -> str:
    """Translate a line of the script. Its variable parts, such as file names, stay as they are."""
    for template in SCRIPT_TEXTS:
        parts = re.split(r"\{(\w+)\}", template)
        pattern = "".join(
            f"(?P<{part}>.+)" if index % 2 else re.escape(part) for index, part in enumerate(parts)
        )
        if match := re.fullmatch(pattern, text):
            return t(template, **match.groupdict())
    return text


def load(path: Path) -> ServerReport:
    try:
        with path.open("rb") as file:
            text = file.read(MAX_BYTES).decode("utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise ServerReportError(t("Cannot read {path}: {error}", path=path, error=error)) from error
    return parse(text)


def parse(text: str) -> ServerReport:
    made = MADE_AT.search(text.partition("\n")[0])
    if not made:
        raise ServerReportError(t("The first line of the server report has no UTC date and time."))
    section, results, skipped = "", [], []
    for raw in text.splitlines():
        line = raw.strip()
        if match := SECTION.match(line):
            section = match[1]
        elif match := LINE.match(line):
            results.append((match[1], section, ADDRESS.sub(_mask, match[2])))
        elif line.startswith("Skipped"):
            skipped.append(section)
    counted = Counter(state for state, _, _ in results)
    total = TOTAL.search(text)
    # A truncated file must not count as a complete check.
    if not total or [int(n) for n in total.groups()] != [
        counted[state] for state in ("FAIL", "WARN", "OK")
    ]:
        raise ServerReportError(t("The server report is incomplete, run the script again."))
    made_at = datetime.strptime(made[1], "%Y-%m-%d %H:%M").replace(tzinfo=UTC)
    return ServerReport(made_at, results, skipped)


def check(report: ServerReport, now: datetime) -> tuple[ToolRun, list[Finding]]:
    findings = []
    for state, section, text in dict.fromkeys(report.results):
        if state == "OK":
            continue
        slug = re.sub(r"[^a-z0-9]+", "-", _ascii(text)).strip("-")[:60]
        findings.append(
            Finding(
                tools=[TOOL],
                rule=f"server/{slug}",
                title=show(section),
                message=show(text),
                severity=SEVERITY[state],
                group=Group.INFRASTRUCTURE,
            )
        )
    good = sum(state == "OK" for state, _, _ in report.results)
    note = t("Run on {date:%Y-%m-%d}, {count} checks passed", date=report.made_at, count=good)
    if report.skipped:
        note += ". " + t(
            "Skipped by the script: {names}", names=", ".join(show(x) for x in report.skipped)
        )
    state = RunState.DONE
    if now - report.made_at > MAX_AGE:
        state = RunState.FAILED
        note += ". " + t("The result is over 30 days old, run the script again")
    return ToolRun(tool=TOOL, state=state, note=note, count=len(findings)), findings
