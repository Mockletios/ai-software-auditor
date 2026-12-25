from __future__ import annotations

from auditor.adapters.base import Adapter, Command, load_json, relative
from auditor.models import Finding, Group, Project, Severity

SECURITY_RULES = {"no-eval", "no-implied-eval", "no-new-func"}


class Eslint(Adapter):
    name = "ESLint"

    def commands(self, project: Project) -> list[Command]:
        if not {"javascript", "typescript"} & project.languages.keys():
            return []
        args = [
            "node", "/opt/eslint/node_modules/eslint/bin/eslint.js",
            "--config", "/opt/eslint/eslint.config.js",
            "--no-error-on-unmatched-pattern", "--format", "json", ".",
        ]  # fmt: skip
        # Code 1 means the code has problems, not that ESLint failed.
        return [Command(args, workdir="/src", ok_codes=(0, 1))]

    def parse(self, output) -> list[Finding]:
        findings = []
        for file in load_json(output):
            for item in file["messages"]:
                rule = item.get("ruleId") or ("syntax-error" if item.get("fatal") else None)
                if not rule:  # A message about ESLint itself, not about the code
                    continue
                is_security = rule in SECURITY_RULES
                serious = is_security or rule == "syntax-error"
                findings.append(
                    Finding(
                        tools=[self.name],
                        rule=f"eslint/{rule}",
                        title=item["message"].splitlines()[0][:160],
                        message=item["message"],
                        severity=Severity.MEDIUM if serious else Severity.LOW,
                        group=Group.SECURITY if is_security else Group.QUALITY,
                        path=relative(file["filePath"]),
                        line=item.get("line") or 0,
                        end_line=item.get("endLine") or 0,
                        cwe=["CWE-95"] if is_security else [],
                    )
                )
        return findings
