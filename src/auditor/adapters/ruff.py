from __future__ import annotations

import json

from auditor.adapters.base import Adapter, Command, load_json, relative
from auditor.models import Finding, Group, Project, Severity

# Cách khai báo tham số của FastAPI, không phải lỗi B008.
FASTAPI = [
    f"fastapi.{name}"
    for name in (
        "Body", "Cookie", "Depends", "File", "Form", "Header", "Path", "Query", "Security",
    )
]  # fmt: skip
CWE = {"S608": ["CWE-89"]}
# Những lỗi làm chương trình hỏng khi chạy tới, không chỉ là phong cách viết.
BROKEN_CODE = ("E9", "F821", "F822", "F823", "PLE", "invalid-syntax")


class Ruff(Adapter):
    name = "Ruff"

    def commands(self, project: Project) -> list[Command]:
        if "python" not in project.languages:
            return []
        args = [
            "ruff", "check", "--isolated", "--ignore-noqa", "--no-cache", "--exit-zero",
            "--no-respect-gitignore", "--select", "E9,F,B,C90,PLE,S", "--ignore", "S101",
            # Phiên bản mới nhất, để không báo sai với cú pháp và annotation kiểu mới.
            "--target-version", "py314",
            "--config", f"lint.flake8-bugbear.extend-immutable-calls={json.dumps(FASTAPI)}",
            "--output-format", "json", "/src",
        ]  # fmt: skip
        return [Command(args)]

    def parse(self, output) -> list[Finding]:
        findings = []
        for item in load_json(output):
            code = item.get("code") or "invalid-syntax"
            is_security = code.startswith("S") and code[1:].isdigit()
            risky = code.startswith(("S3", "S5", "S6")) and code != "S311"
            if code.startswith(BROKEN_CODE) or risky:
                severity = Severity.MEDIUM
            else:
                severity = Severity.LOW
            findings.append(
                Finding(
                    tools=[self.name],
                    rule=f"ruff/{code}",
                    title=item["message"].splitlines()[0][:160],
                    message=item["message"],
                    severity=severity,
                    group=Group.SECURITY if is_security else Group.QUALITY,
                    path=relative(item["filename"]),
                    line=item["location"]["row"],
                    end_line=item["end_location"]["row"],
                    cwe=CWE.get(code, []),
                    fix=(item.get("fix") or {}).get("message") or "",
                    reference=item.get("url") or "",
                )
            )
        return findings
