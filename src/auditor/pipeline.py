"""Nối các bước: nhận source, nhận diện, quét trong sandbox, gộp, xác minh, chấm điểm."""

from __future__ import annotations

import tempfile
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

from auditor import (
    __version__,
    ai,
    detect,
    git_state,
    merge,
    reviews,
    scoring,
    server_report,
    systemd,
    triage,
    workspace,
)
from auditor.adapters import ALL, Adapter, ToolError
from auditor.live import checks, environment
from auditor.live.profile import Profile, ProfileError
from auditor.models import AuditResult, Coverage, Finding, Group, Project, RunState, ToolRun
from auditor.redact import Snippets, redact_text
from auditor.sandbox import Sandbox, SandboxError

Progress = Callable[[str], None]
PARALLEL_TOOLS = 2


def audit(
    source: str,
    *,
    runtime: str = "auto",
    provider: ai.Provider | None = None,
    ai_max_tokens: int = 200_000,
    reviewed: reviews.ReviewList | None = None,
    profile: Profile | None = None,
    server: server_report.ServerReport | None = None,
    progress: Progress = lambda _: None,
) -> AuditResult:
    started = datetime.now(UTC)
    Sandbox.check_ready()
    if profile:
        environment.check_ready()
    temp = Path(tempfile.mkdtemp(prefix="auditor-"))
    try:
        root = temp / "src"
        progress("Nhận source code")
        name, notes = workspace.prepare(source, root)
        if reviewed and reviewed.project != name:
            raise reviews.ReviewError(
                f"Danh sách đã xem xét là của dự án {reviewed.project}, không phải {name}."
            )
        if profile and profile.name != name:
            raise ProfileError(f"Hồ sơ này của dự án {profile.name}, không phải {name}.")
        project = detect.detect(root, name, source, notes)
        sandbox = Sandbox(root, runtime=runtime)
        git_state.read(project, sandbox)
        outdated = git_state.warning(project.git)
        if outdated:
            progress(outdated)

        def scan(adapter: Adapter) -> tuple[ToolRun, list[Finding]]:
            run, found = run_tool(adapter, project, sandbox)
            progress(f"{run.tool}: {run.state.value}, {run.count} cảnh báo")
            return run, found

        with ThreadPoolExecutor(PARALLEL_TOOLS) as pool:
            outcomes = list(pool.map(scan, ALL))
        runs = [run for run, _ in outcomes]
        raw = [finding for _, found in outcomes for finding in found]

        run, found = systemd.check(project, root)
        runs.append(run)
        raw += found

        snippets = Snippets(root, [f for f in raw if f.rule.startswith("secret/")])
        findings = merge.merge(raw)
        triage.triage(findings, root)
        if profile:
            live = checks.run(root, profile, runtime=sandbox.runtime, progress=progress)
            runs += live.runs
            findings += live.findings
        if server:
            run, found = server_report.check(server, started)
            runs.append(run)
            findings += found
        findings = merge.in_order(findings)
        for finding in findings:
            finding.message = redact_text(finding.message)
            finding.title = redact_text(finding.title)
            if not finding.evidence:
                finding.evidence = snippets.read(finding.path, finding.line, finding.end_line)
        merge.add_fingerprints(findings)
        reviews.add_file_hashes(findings, root)
        if reviewed:
            reviews.apply(findings, reviewed)

        ai_note = _verify(findings, snippets, runs, provider, ai_max_tokens, progress)
        coverage = build_coverage(project, runs)
        gate, reasons = scoring.gate(findings, runs, project.unpinned_manifests, outdated)
        return AuditResult(
            auditor_version=__version__,
            started_at=started,
            finished_at=datetime.now(UTC),
            sandbox_runtime=sandbox.runtime,
            project=project,
            runs=runs,
            coverage=coverage,
            findings=findings,
            scores=scoring.score(findings, coverage),
            gate=gate,
            gate_reasons=reasons,
            ai_note=ai_note,
        )
    finally:
        workspace.remove(temp)


def run_tool(adapter: Adapter, project: Project, sandbox: Sandbox) -> tuple[ToolRun, list[Finding]]:
    commands = adapter.commands(project)
    if not commands:
        note = "Dự án không có loại file mà công cụ này kiểm tra"
        return ToolRun(tool=adapter.name, state=RunState.SKIPPED, note=note), []
    started = time.monotonic()
    findings: list[Finding] = []
    errors = []
    for command in commands:
        try:
            output = sandbox.run(command.args, workdir=command.workdir)
            if output.code not in command.ok_codes:
                detail = output.stderr.strip()[-300:]
                raise ToolError(f"Kết thúc với mã {output.code}. {detail}")
            findings += adapter.parse(output)
        except (ToolError, SandboxError) as error:
            errors.append(redact_text(str(error)))
        except (KeyError, TypeError, ValueError) as error:
            errors.append(f"Định dạng kết quả không như mong đợi: {error!r}")
    findings = adapter.combine(findings)
    run = ToolRun(
        tool=adapter.name,
        state=RunState.FAILED if errors else RunState.DONE,
        note=" ".join(errors),
        seconds=round(time.monotonic() - started, 1),
        count=len(findings),
    )
    return run, findings


def _verify(findings, snippets, runs, provider, max_tokens, progress) -> str:
    if provider is None:
        return "AI không được bật. Các lỗi nghi ngờ cần người xem lại."
    gitleaks = next(run for run in runs if run.tool == "Gitleaks")
    if gitleaks.state is not RunState.DONE:
        return "AI không chạy vì Gitleaks lỗi, không chắc đã che hết secrets trước khi gửi code."
    return ai.verify(findings, snippets, provider, max_tokens=max_tokens, progress=progress)


def build_coverage(project: Project, runs: list[ToolRun]) -> list[Coverage]:
    state = {run.tool: run.state for run in runs}

    def tools(name: str, group: Group, *needed: str, missing: str = "") -> Coverage:
        states = [state[tool] for tool in needed]
        checked = RunState.DONE in states and RunState.FAILED not in states
        note = "Bằng " + ", ".join(t for t in needed if state[t] is RunState.DONE)
        if RunState.FAILED in states:
            note = "Công cụ chạy lỗi: " + ", ".join(
                tool for tool in needed if state[tool] is RunState.FAILED
            )
        elif not checked:
            note = missing
        return Coverage(name=name, group=group, checked=checked, note=note)

    def live(name: str, group: Group, *needed: str, note: str = "") -> Coverage:
        if any(tool not in state for tool in needed):
            return missing(name, group, "Cần chạy thử ứng dụng, thêm --profile")
        item = tools(name, group, *needed)
        if item.checked and note:
            item.note = note
        return item

    def missing(name: str, group: Group, note: str) -> Coverage:
        return Coverage(name=name, group=group, checked=False, note=note)

    items = [
        tools("Lỗi lập trình, code thừa, code phức tạp", Group.QUALITY, "Ruff", "ESLint",
              missing="Chỉ hỗ trợ Python, JavaScript và TypeScript"),
        live("Đúng yêu cầu nghiệp vụ", Group.WORKFLOW, checks.RULES,
             note="Chỉ trong phạm vi các quy tắc ghi trong hồ sơ dự án"),
        tools("Lỗ hổng trong source code", Group.SECURITY, "Semgrep",
              missing="Chưa có bộ rule cho ngôn ngữ này"),
        tools("Secrets bị lộ", Group.SECURITY, "Gitleaks"),
        dependencies(project, tools("Lỗ hổng trong thư viện", Group.SECURITY, "Trivy")),
        live("Đăng nhập và phân quyền khi ứng dụng chạy", Group.SECURITY,
             checks.ACCESS, checks.RULES),
        live("API với dữ liệu lạ", Group.QUALITY, checks.FUZZ),
        live("Workflow trên trình duyệt", Group.WORKFLOW, checks.BROWSER),
        live("Quét lỗ hổng web từ bên ngoài", Group.SECURITY, checks.ZAP),
        live("Khả năng chịu tải", Group.PERFORMANCE, checks.LOAD,
             note="Đo trên bản sao, chưa phải tốc độ của máy chủ thật"),
        live("Không trùng, không mất dữ liệu khi có tải", Group.PERFORMANCE,
             checks.LOAD, checks.AFTER_LOAD),
    ]  # fmt: skip
    if project.dockerfiles:
        items.append(tools("Dockerfile", Group.INFRASTRUCTURE, "Trivy"))
    if project.nginx_configs:
        items.append(tools("Cấu hình nginx", Group.INFRASTRUCTURE, "Gixy"))
    if project.systemd_units:
        items.append(
            tools(
                "File systemd", Group.INFRASTRUCTURE, systemd.TOOL, missing="Không có file .service"
            )
        )
    name = "Máy chủ, tường lửa, SSH"
    if server_report.TOOL in state:
        items.append(tools(name, Group.INFRASTRUCTURE, server_report.TOOL))
    else:
        note = "Cần file kết quả của scripts/server_check.sh, thêm --server-report"
        items.append(missing(name, Group.INFRASTRUCTURE, note))
    return items


def dependencies(project: Project, item: Coverage) -> Coverage:
    if not project.manifests:
        item.checked = False
        item.note = "Không thấy file khai báo thư viện"
    elif project.unpinned_manifests and item.checked:
        # Trivy bỏ qua thư viện không có phiên bản cố định mà không báo gì.
        item.checked = False
        item.note = "Không tra được vì thiếu phiên bản cố định: " + ", ".join(
            project.unpinned_manifests
        )
    return item
