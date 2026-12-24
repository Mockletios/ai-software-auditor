"""Đọc file .service trong source: dịch vụ nào chạy bằng root, dịch vụ nào thiếu lớp bảo vệ."""

from __future__ import annotations

from pathlib import Path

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
    note = "; ".join(errors) or (f"{len(units)} dịch vụ" if units else "Không có file .service")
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
                title="Dịch vụ chạy bằng root",
                message="Lỗi trong chương trình này có thể ảnh hưởng cả máy chủ."
                + ("" if user else " File không ghi User= nên systemd dùng root."),
                severity=Severity.MEDIUM,
                line=line,
                end_line=line,
                fix="Đặt User= là một tài khoản riêng, chỉ có quyền mà dịch vụ cần.",
                **common,
            )
        )
    missing = [name for name in GUARDS if value(name).lower() in OFF]
    if missing:
        findings.append(
            Finding(
                rule="systemd/hardening",
                title="Dịch vụ thiếu lớp bảo vệ của systemd",
                message=f"Chưa bật: {', '.join(missing)}. Lớp này có thể nằm ở file cấu hình khác "
                "trên máy chủ.",
                severity=Severity.LOW,
                line=start,
                end_line=start,
                fix="Thêm NoNewPrivileges=true, ProtectSystem=full và PrivateTmp=true.",
                **common,
            )
        )
    return findings
