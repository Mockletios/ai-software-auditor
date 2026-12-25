"""Connects the steps: take the source, detect, scan in the sandbox, merge, verify, score."""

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
from auditor.i18n import t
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
        progress(t("Taking the source code"))
        name, notes = workspace.prepare(source, root)
        if reviewed and reviewed.project != name:
            raise reviews.ReviewError(
                t(
                    "The reviewed list belongs to {other}, not {name}.",
                    other=reviewed.project,
                    name=name,
                )
            )
        if profile and profile.name != name:
            raise ProfileError(
                t("This profile belongs to {other}, not {name}.", other=profile.name, name=name)
            )
        project = detect.detect(root, name, source, notes)
        sandbox = Sandbox(root, runtime=runtime)
        git_state.read(project, sandbox)
        outdated = git_state.warning(project.git)
        if outdated:
            progress(outdated)

        def scan(adapter: Adapter) -> tuple[ToolRun, list[Finding]]:
            run, found = run_tool(adapter, project, sandbox)
            progress(
                t(
                    "{tool}: {state}, {count} findings",
                    tool=t(run.tool),
                    state=run.state.value,
                    count=run.count,
                )
            )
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
        note = t("The project has no files that this tool checks")
        return ToolRun(tool=adapter.name, state=RunState.SKIPPED, note=note), []
    started = time.monotonic()
    findings: list[Finding] = []
    errors = []
    for command in commands:
        try:
            output = sandbox.run(command.args, workdir=command.workdir)
            if output.code not in command.ok_codes:
                detail = output.stderr.strip()[-300:]
                raise ToolError(
                    t("Exited with code {code}. {detail}", code=output.code, detail=detail)
                )
            findings += adapter.parse(output)
        except (ToolError, SandboxError) as error:
            errors.append(redact_text(str(error)))
        except (KeyError, TypeError, ValueError) as error:
            errors.append(t("Unexpected output format: {error!r}", error=error))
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
        return t("AI is off. Suspected findings need a person to review them.")
    gitleaks = next(run for run in runs if run.tool == "Gitleaks")
    if gitleaks.state is not RunState.DONE:
        return t(
            "AI did not run because Gitleaks failed, so secrets in the code might not be masked."
        )
    return ai.verify(findings, snippets, provider, max_tokens=max_tokens, progress=progress)


def build_coverage(project: Project, runs: list[ToolRun]) -> list[Coverage]:
    state = {run.tool: run.state for run in runs}

    def tools(name: str, group: Group, *needed: str, missing: str = "") -> Coverage:
        states = [state[tool] for tool in needed]
        checked = RunState.DONE in states and RunState.FAILED not in states
        note = t("By {tools}", tools=", ".join(t(x) for x in needed if state[x] is RunState.DONE))
        if RunState.FAILED in states:
            failed = ", ".join(t(tool) for tool in needed if state[tool] is RunState.FAILED)
            note = t("Tool failed: {tools}", tools=failed)
        elif not checked:
            note = missing
        return Coverage(name=name, group=group, checked=checked, note=note)

    def live(name: str, group: Group, *needed: str, note: str = "") -> Coverage:
        if any(tool not in state for tool in needed):
            return missing(name, group, t("Needs a running copy of the app, add --profile"))
        item = tools(name, group, *needed)
        if item.checked and note:
            item.note = note
        return item

    def missing(name: str, group: Group, note: str) -> Coverage:
        return Coverage(name=name, group=group, checked=False, note=note)

    items = [
        tools(t("Programming errors, dead code, complex code"), Group.QUALITY, "Ruff", "ESLint",
              missing=t("Only Python, JavaScript and TypeScript are supported")),
        live(t("Business rules"), Group.WORKFLOW, checks.RULES,
             note=t("Only the rules written in the project's profile")),
        tools(t("Vulnerabilities in the source code"), Group.SECURITY, "Semgrep",
              missing=t("There are no rules for this language yet")),
        tools(t("Leaked secrets"), Group.SECURITY, "Gitleaks"),
        dependencies(project, tools(t("Vulnerable dependencies"), Group.SECURITY, "Trivy")),
        live(t("Login and access control in the running app"), Group.SECURITY,
             checks.ACCESS, checks.RULES),
        live(t("API with unexpected input"), Group.QUALITY, checks.FUZZ),
        live(t("Workflows in a browser"), Group.WORKFLOW, checks.BROWSER),
        live(t("Web vulnerability scan from outside"), Group.SECURITY, checks.ZAP),
        live(t("Behaviour under load"), Group.PERFORMANCE, checks.LOAD,
             note=t("Measured on the copy, not the speed of the real server")),
        live(t("No duplicated or lost data under load"), Group.PERFORMANCE,
             checks.LOAD, checks.AFTER_LOAD),
    ]  # fmt: skip
    if project.dockerfiles:
        items.append(tools("Dockerfile", Group.INFRASTRUCTURE, "Trivy"))
    if project.nginx_configs:
        items.append(tools(t("nginx configuration"), Group.INFRASTRUCTURE, "Gixy"))
    if project.systemd_units:
        items.append(
            tools(
                t("systemd files"),
                Group.INFRASTRUCTURE,
                systemd.TOOL,
                missing=t("No .service files"),
            )
        )
    name = t("Server, firewall, SSH")
    if server_report.TOOL in state:
        items.append(tools(name, Group.INFRASTRUCTURE, server_report.TOOL))
    else:
        note = t("Needs the output of scripts/server_check.sh, add --server-report")
        items.append(missing(name, Group.INFRASTRUCTURE, note))
    return items


def dependencies(project: Project, item: Coverage) -> Coverage:
    if not project.manifests:
        item.checked = False
        item.note = t("No dependency file found")
    elif project.unpinned_manifests and item.checked:
        # Trivy silently skips dependencies that have no pinned version.
        item.checked = False
        files = ", ".join(project.unpinned_manifests)
        item.note = t("Cannot check without pinned versions: {files}", files=files)
    return item
