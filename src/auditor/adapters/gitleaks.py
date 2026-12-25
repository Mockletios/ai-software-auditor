from __future__ import annotations

from auditor.adapters.base import Adapter, Command, load_json, relative
from auditor.i18n import t
from auditor.models import Finding, Group, Project, Severity


class Gitleaks(Adapter):
    name = "Gitleaks"

    def commands(self, project: Project) -> list[Command]:
        common = [
            "--no-banner", "--redact", "--exit-code", "0", "--ignore-gitleaks-allow",
            "--report-format", "json", "--report-path", "-", "/src",
        ]  # fmt: skip
        commands = [Command(["gitleaks", "dir", *common])]
        if project.has_git_history:
            commands.append(Command(["gitleaks", "git", *common]))
        return commands

    def parse(self, output) -> list[Finding]:
        findings = []
        for item in load_json(output) or []:
            commit = item.get("Commit", "")
            message = item.get("Description", "")
            if commit:
                message += " " + t("Found in the Git history, commit {commit}.", commit=commit[:12])
            title = (
                t("Secret leaked in the Git history") if commit else t("Secret leaked in the code")
            )
            findings.append(
                Finding(
                    tools=[self.name],
                    rule=f"secret/{item['RuleID']}",
                    title=title,
                    message=message,
                    severity=Severity.HIGH,
                    group=Group.SECURITY,
                    path=relative(item["File"]),
                    # Line numbers of an old commit do not match the current file.
                    line=0 if commit else item["StartLine"],
                    end_line=0 if commit else item["EndLine"],
                    cwe=["CWE-798"],
                    fix=t(
                        "Revoke this key at the provider and create a new one. Removing it from "
                        "the code is not enough, because it stays in the Git history."
                    ),
                )
            )
        return findings

    def combine(self, findings: list[Finding]) -> list[Finding]:
        current = [finding for finding in findings if finding.line]
        seen = {(finding.path, finding.rule) for finding in current}
        for finding in findings:
            if not finding.line and (finding.path, finding.rule) not in seen:
                seen.add((finding.path, finding.rule))
                current.append(finding)
        return current
