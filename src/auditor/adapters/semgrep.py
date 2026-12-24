from __future__ import annotations

import re

from auditor.adapters.base import Adapter, Command, load_json, relative
from auditor.models import Finding, Group, Project, Severity

RULES = "/opt/semgrep-rules"
RULE_DIRS = {
    "python", "javascript", "typescript", "go", "java", "kotlin", "php", "ruby", "rust",
    "csharp", "c", "scala", "swift", "bash",
}  # fmt: skip
# Báo nhầm khi __init__ có lambda. Ruff có rule PLE0101 kiểm tra đúng lỗi này.
REPLACED_BY_RUFF = "python.lang.correctness.return-in-init"
SEVERITY = {"ERROR": Severity.HIGH, "WARNING": Severity.MEDIUM, "INFO": Severity.LOW}


class Semgrep(Adapter):
    name = "Semgrep"

    def commands(self, project: Project) -> list[Command]:
        rules = {language for language in project.languages if language in RULE_DIRS}
        if "typescript" in rules:
            rules.add("javascript")
        if not rules:
            return []
        configs = [arg for rule in sorted(rules) for arg in ("--config", f"{RULES}/{rule}")]
        args = [
            "semgrep", "scan", "--json", "--quiet", "--metrics", "off",
            "--disable-version-check", "--no-git-ignore", "--disable-nosem",
            "--x-ignore-semgrepignore-files", *configs, "/src",
        ]  # fmt: skip
        return [Command(args)]

    def parse(self, output) -> list[Finding]:
        findings = []
        for item in load_json(output)["results"]:
            extra = item["extra"]
            metadata = extra.get("metadata", {})
            rule = item["check_id"].removeprefix("opt.semgrep-rules.")
            is_security = metadata.get("category") == "security" or ".security." in rule
            # Bỏ các rule về phong cách và i18n: hàng trăm cảnh báo, gần như không có lỗi thật.
            if not is_security and metadata.get("category") != "correctness":
                continue
            if rule == REPLACED_BY_RUFF:
                continue
            severity = SEVERITY.get(extra.get("severity", ""), Severity.LOW)
            # Giữ nguyên mức khi hậu quả nặng, như SQL injection, dù công cụ chưa chắc chắn.
            unsure = "LOW" in (metadata.get("confidence"), metadata.get("likelihood"))
            if unsure and metadata.get("impact") != "HIGH":
                severity = severity.lowered()
            # Rule "audit" chỉ đánh dấu chỗ nên đọc lại, không khẳng định có lỗ hổng.
            if ".audit." in rule and metadata.get("confidence") == "LOW":
                severity = max(severity, Severity.MEDIUM, key=lambda level: level.rank)
            if not is_security:
                severity = severity.lowered()
            references = metadata.get("references") or []
            findings.append(
                Finding(
                    tools=[self.name],
                    rule=rule,
                    title=rule.rsplit(".", 1)[-1].replace("-", " "),
                    message=" ".join(extra.get("message", "").split()),
                    severity=severity,
                    group=Group.SECURITY if is_security else Group.QUALITY,
                    path=relative(item["path"]),
                    line=item["start"]["line"],
                    end_line=item["end"]["line"],
                    cwe=_cwe(metadata.get("cwe")),
                    reference=references[0] if references else "",
                )
            )
        return findings


def _cwe(value: str | list[str] | None) -> list[str]:
    values = [value] if isinstance(value, str) else value or []
    return sorted({match for text in values for match in re.findall(r"CWE-\d+", text)})
