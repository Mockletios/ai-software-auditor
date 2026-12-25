from __future__ import annotations

from auditor.adapters.base import Adapter, Command, load_json, relative
from auditor.models import Finding, Group, Project, Severity

SEVERITY = {"HIGH": Severity.HIGH, "MEDIUM": Severity.MEDIUM}
# Gixy rates a visible nginx version as HIGH, but on its own it does not allow an attack.
MINOR_PLUGINS = {"version_disclosure"}


class Gixy(Adapter):
    name = "Gixy"

    def commands(self, project: Project) -> list[Command]:
        # Code 1 means the configuration has problems, not that Gixy failed.
        return [
            Command(["gixy", "--format", "json", f"/src/{path}"], ok_codes=(0, 1))
            for path in project.nginx_configs
        ]

    def parse(self, output) -> list[Finding]:
        findings = []
        for item in load_json(output):
            severity = SEVERITY.get(item.get("severity", ""), Severity.LOW)
            if item["plugin"] in MINOR_PLUGINS:
                severity = Severity.LOW
            findings.append(
                Finding(
                    tools=[self.name],
                    rule=f"nginx/{item['plugin']}",
                    title=item.get("summary") or item["plugin"],
                    message=item.get("reason") or item.get("description", ""),
                    severity=severity,
                    group=Group.INFRASTRUCTURE,
                    path=relative(item.get("file") or item["path"]),
                    line=item.get("line") or 0,
                    fix="; ".join(fix["title"] for fix in item.get("fixes") or []),
                    reference=item.get("reference", ""),
                )
            )
        return findings
