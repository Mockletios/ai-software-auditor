"""Reads .service files in the source: which run as root, which lack systemd's protections."""

from __future__ import annotations

from pathlib import Path

from auditor.i18n import t
from auditor.models import Finding, Group, Project, RunState, Severity, ToolRun

TOOL = "systemd"
MAX_BYTES = 200_000
GUARDS = ("NoNewPrivileges", "ProtectSystem", "PrivateTmp")
OFF = {"", "no", "false", "0", "off"}


def check(project: Project, root: Path) -> tuple[ToolRun, list[Finding]]:
    units = [path for path in project.systemd_units if path.endswith(".service")]
    findings, errors = [], []
    for path in units:
        try:
            with (root / path).open("rb") as file:
                findings += read_unit(path, file.read(MAX_BYTES).decode("utf-8", "replace"))
        except OSError as error:
            errors.append(f"{path}: {error.strerror}")
    state = RunState.FAILED if errors else RunState.DONE if units else RunState.SKIPPED
    done = t("{count} services", count=len(units)) if units else t("No .service files")
    note = "; ".join(errors) or done
    return ToolRun(tool=TOOL, state=state, note=note, count=len(findings)), findings


def read_unit(path: str, text: str) -> list[Finding]:
    settings: dict[str, tuple[str, int]] = {}
    section, start = "", 1
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if line.startswith("["):
            section = line
            if section == "[Service]":
                start = number
        elif section == "[Service]" and "=" in line and line[0] not in "#;":
            name, value = line.split("=", 1)
            settings[name.strip()] = value.strip(), number
    if not settings:
        return []

    def value(name: str) -> str:
        return settings.get(name, ("", 0))[0]

    common = {"tools": [TOOL], "path": path, "group": Group.INFRASTRUCTURE, "cwe": ["CWE-250"]}
    findings = []
    user, line = settings.get("User", ("", start))
    if user in ("", "root", "0") and value("DynamicUser").lower() in OFF:
        findings.append(
            Finding(
                rule="systemd/root",
                title=t("Service runs as root"),
                message=t("A bug in this program can affect the whole server.")
                + ("" if user else " " + t("The file has no User=, so systemd uses root.")),
                severity=Severity.MEDIUM,
                line=line,
                end_line=line,
                fix=t(
                    "Set User= to a separate account that has only the access the service needs."
                ),
                **common,
            )
        )
    missing = [name for name in GUARDS if value(name).lower() in OFF]
    if missing:
        findings.append(
            Finding(
                rule="systemd/hardening",
                title=t("Service lacks systemd protections"),
                message=t(
                    "Not enabled: {names}. They may be set in another file on the server.",
                    names=", ".join(missing),
                ),
                severity=Severity.LOW,
                line=start,
                end_line=start,
                fix=t("Add NoNewPrivileges=true, ProtectSystem=full and PrivateTmp=true."),
                **common,
            )
        )
    return findings
