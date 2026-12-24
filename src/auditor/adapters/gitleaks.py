from __future__ import annotations

from auditor.adapters.base import Adapter, Command, load_json, relative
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
                message += f" Nằm trong lịch sử Git, commit {commit[:12]}."
            place = "lịch sử Git" if commit else "code"
            findings.append(
                Finding(
                    tools=[self.name],
                    rule=f"secret/{item['RuleID']}",
                    title=f"Secrets bị lộ trong {place}",
                    message=message,
                    severity=Severity.HIGH,
                    group=Group.SECURITY,
                    path=relative(item["File"]),
                    # Số dòng của commit cũ không khớp với file hiện tại.
                    line=0 if commit else item["StartLine"],
                    end_line=0 if commit else item["EndLine"],
                    cwe=["CWE-798"],
                    fix="Thu hồi khóa này ở nhà cung cấp và tạo khóa mới. Chỉ xóa khỏi code là "
                    "chưa đủ vì khóa vẫn nằm trong lịch sử Git.",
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
