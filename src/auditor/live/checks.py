"""Runs each group of tests on the copy and turns the results into common findings."""

from __future__ import annotations

import json
import re
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from html import unescape
from pathlib import Path

from auditor.i18n import mark, t
from auditor.live.environment import KIT, ZAP_IMAGE, Environment
from auditor.live.profile import Load, Profile
from auditor.models import Finding, Group, RunState, Severity, Status, ToolRun
from auditor.sandbox import SandboxError

ACCESS, RULES = mark("API access control"), mark("Business rules")
BROWSER, FUZZ = "Playwright", "Schemathesis"
LOAD, AFTER_LOAD, ZAP = "k6", mark("Data after the load test"), "ZAP"
FRAME = re.compile(r'File "/src/([^"]+)", line (\d+)')
ROLES = {"anonymous": mark("a visitor without login"), "user": mark("an ordinary user")}
RAISED = re.compile(r"^((?:\w+\.)*[A-Z]\w+)(?::|$)")


class CheckError(Exception):
    """The group did not run to the end, so it must not be reported as checked."""


@dataclass
class LiveResult:
    runs: list[ToolRun] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)


def run(
    source: Path, profile: Profile, *, runtime: str, progress: Callable[[str], None]
) -> LiveResult:
    result = LiveResult()
    progress(t("Building the copy of the app"))
    try:
        with Environment(source, profile, runtime=runtime) as env:
            for tool, check in CHECKS.items():
                step, found = _step(tool, check, env)
                result.runs.append(step)
                result.findings += found
                progress(
                    t(
                        "{tool}: {state}, {count} findings",
                        tool=t(tool),
                        state=step.state.value,
                        count=step.count,
                    )
                )
    except SandboxError as error:
        done = {step.tool for step in result.runs}
        note = t("The copy of the app does not run: {error}", error=error)
        result.runs += [
            ToolRun(tool=tool, state=RunState.FAILED, note=note)
            for tool in CHECKS
            if tool not in done
        ]
    return result


def _step(tool: str, check, env: Environment) -> tuple[ToolRun, list[Finding]]:
    started = time.monotonic()
    found: list[Finding] = []
    state = RunState.DONE
    try:
        note = check(env, found)
        if not env.app_state().get("Running"):
            raise CheckError(t("The app stopped during the check."))
    except (CheckError, SandboxError) as error:
        state, note = RunState.FAILED, str(error)
    except (AttributeError, KeyError, TypeError, ValueError) as error:
        state, note = RunState.FAILED, t("Unexpected output format: {error!r}", error=error)
    seconds = round(time.monotonic() - started, 1)
    return ToolRun(tool=tool, state=state, note=note, seconds=seconds, count=len(found)), found


def _json(env: Environment, args: list[str], timeout: int):
    done = env.run(args, timeout=timeout)
    if done.returncode != 0:
        detail = done.stderr.strip()[-500:]
        raise CheckError(
            t("Exited with code {code}. {detail}", code=done.returncode, detail=detail)
        )
    return json.loads(done.stdout)


# --- Access control


def check_access(env: Environment, found: list[Finding]) -> str:
    access = env.profile.access
    if not access.whoami:
        raise CheckError(
            t("The profile has no whoami route, so whether the test login works is unknown.")
        )
    report = _json(env, ["python3", "/kit/run_access.py", access.model_dump_json()], 180)
    found += access_findings(report)
    if not report["session_alive"]:
        raise CheckError(
            t(
                "The whoami route does not tell a signed-in user from a visitor, so the results "
                "cannot be trusted."
            )
        )
    if not report["checked"]:
        raise CheckError(t("There is no route to check."))
    opened = len(report["public"])
    return t(
        "{count} calls, {public} routes are public on purpose",
        count=report["checked"],
        public=opened,
    )


def access_findings(report: dict) -> list[Finding]:
    findings = []
    for problem in report["problems"]:
        status, role, route = problem["status"], t(ROLES[problem["role"]]), problem["route"]
        opened = 200 <= status < 300
        message = t(
            "{route} called by {role} returned {status}, it should be 401 or 403.",
            route=route,
            role=role,
            status=status,
        )
        if not opened:
            message += " " + t(
                "The request passed the access check before it was stopped for another reason."
            )
        findings.append(
            Finding(
                tools=[ACCESS],
                rule=f"access/{problem['role']}/{route.replace(' ', '-')}",
                title=t("Route does not stop {role}", role=role),
                message=message,
                severity=Severity.HIGH if opened else Severity.MEDIUM,
                status=Status.CONFIRMED if opened else Status.SUSPECTED,
                group=Group.SECURITY,
                cwe=["CWE-862"],
                evidence=f"{route} -> {status}",
                fix=t(
                    "Check access before handling the request. If the route is public on purpose, "
                    "add it to public in the profile."
                ),
            )
        )
    return findings


# --- Rules and browser


def _rules(module: str, tool: str):
    def check(env: Environment, found: list[Finding]) -> str:
        if not env.profile.file(f"{module}.py").is_file():
            raise CheckError(t("The profile has no {file}.", file=f"{module}.py"))
        results = _json(env, ["python3", "/kit/run_rules.py", module], 600)
        found += rule_findings(results, tool)
        if not results:
            raise CheckError(t("{file} has no rules.", file=f"{module}.py"))
        if broken := [item for item in results if item["state"] == "error"]:
            names = "; ".join(f"{item['title']} ({item['detail']})" for item in broken)
            raise CheckError(
                t(
                    "{failed} of {total} rules could not run: {names}",
                    failed=len(broken),
                    total=len(results),
                    names=names,
                )
            )
        kept = sum(item["state"] == "passed" for item in results)
        return t("{passed} of {total} rules passed", passed=kept, total=len(results))

    return check


def rule_findings(results: list[dict], tool: str) -> list[Finding]:
    return [
        Finding(
            tools=[tool],
            rule=f"rule/{item['id']}",
            title=item["title"],
            message=t("The copy of the app broke this rule. {detail}", detail=item["detail"]),
            severity=Severity(item["severity"]),
            status=Status.CONFIRMED,
            group=Group(item["group"]),
            cwe=[item["cwe"]] if item["cwe"] else [],
            fix=item["fix"],
        )
        for item in results
        if item["state"] == "failed"
    ]


# --- Load test


def check_load(env: Environment, found: list[Finding]) -> str:
    if not env.profile.file("load.js").is_file():
        raise CheckError(t("The profile has no {file}.", file="load.js"))
    limits = env.profile.load
    options = limits.model_dump() | {"ready": env.profile.app.ready}
    command = ["python3", "/kit/run_load.py", json.dumps(options)]
    report = _json(env, command, limits.seconds + 180)
    metrics = report["metrics"]
    if not metrics["http_reqs"]["count"]:
        raise CheckError(t("k6 could not send any request."))
    found += load_findings(report, limits)
    lost, kept = _writes(metrics)
    if not lost + kept:
        raise CheckError(
            t("load.js does not read back what it wrote, so lost data would go unnoticed.")
        )
    times, back = metrics["http_req_duration"], report["recovery"]
    recovered = (
        t("did not recover") if back is None else t("recovered after {seconds} s", seconds=back)
    )
    return t(
        "{users} concurrent users for {seconds} s, {rate:.0f} requests per second. "
        "p95 {p95:.0f} ms, p99 {p99:.0f} ms, errors {errors:.2%}, lost {lost} of {writes} writes, "
        "{recovered}. Measured on the machine that runs the audit, not on the real server",
        users=limits.users, seconds=limits.seconds, rate=metrics["http_reqs"]["rate"],
        p95=times["p(95)"], p99=times["p(99)"], errors=metrics["http_req_failed"]["value"],
        lost=lost, writes=lost + kept, recovered=recovered,
    )  # fmt: skip


def _writes(metrics: dict) -> tuple[int, int]:
    names = ("audit_lost_writes", "audit_kept_writes")
    lost, kept = (round(metrics.get(name, {}).get("count", 0)) for name in names)
    return lost, kept


def load_findings(report: dict, limits: Load) -> list[Finding]:
    metrics = report["metrics"]
    slow, failed = metrics["http_req_duration"]["p(95)"], metrics["http_req_failed"]["value"]
    lost, _ = _writes(metrics)
    # Speed depends on the machine that runs the audit, so it is only suspected. Lost data is not.
    problems = [
        (lost > 0, "lost-writes", t("Data is lost with concurrent users"), Severity.CRITICAL,
         Status.CONFIRMED,
         t("{count} writes were reported as successful but could not be read back.", count=lost)),
        (failed > limits.error_rate, "errors", t("High error rate under load"), Severity.HIGH,
         Status.SUSPECTED,
         t("{rate:.2%} of requests failed, the limit is {limit:.2%}.",
           rate=failed, limit=limits.error_rate)),
        (slow > limits.p95_ms, "slow", t("Slow responses under load"), Severity.MEDIUM,
         Status.SUSPECTED,
         t("p95 is {time:.0f} ms, the limit is {limit} ms.", time=slow, limit=limits.p95_ms)),
        (report["recovery"] is None, "recovery", t("Does not recover after the load ends"),
         Severity.HIGH, Status.SUSPECTED,
         t("After 60 seconds the app was still slow or failing.")),
    ]  # fmt: skip
    return [
        Finding(
            tools=[LOAD],
            rule=f"load/{name}",
            title=title,
            message=message
            + " "
            + t("Tested with {users} concurrent users on the copy.", users=limits.users),
            severity=severity,
            status=status,
            group=Group.PERFORMANCE,
        )
        for wrong, name, title, severity, status, message in problems
        if wrong
    ]


# --- Web scan


def check_zap(env: Environment, found: list[Finding]) -> str:
    code = (
        "import sys; sys.path[:0] = ['/kit', '/profile']; "
        "from actors import tokens; print(tokens()['user'])"
    )
    token = env.run(["python3", "-c", code])
    if token.returncode != 0:
        raise CheckError(t("Could not sign in to the copy to scan it."))
    minutes = env.profile.scan.minutes
    values = {
        "{base}": env.app_url,
        "{token}": token.stdout.strip(),
        "{minutes}": str(minutes),
        "{exclude}": json.dumps([f"{env.app_url}.*{rule}.*" for rule in env.profile.fuzz.exclude]),
    }
    plan = (KIT / "zap.yaml").read_text(encoding="utf-8")
    for name, value in values.items():
        plan = plan.replace(name, value)
    env.write("zap.yaml", plan)
    # Code 2 means the scan finished with warnings.
    script = (
        "/zap/zap.sh -cmd -silent -dir /tmp/zap -autorun /work/zap.yaml >/tmp/log 2>&1; code=$?; "
        "[ $code = 0 ] || [ $code = 2 ] || { tail -c 1500 /tmp/log >&2; exit 1; }; "
        "cat /tmp/zap.json"
    )
    home = {"HOME": "/tmp"}  # noqa: S108
    done = env.run(["sh", "-c", script], timeout=minutes * 60 + 300, image=ZAP_IMAGE, env=home)
    if done.returncode != 0:
        raise CheckError(t("ZAP failed. {detail}", detail=done.stderr.strip()[-500:]))
    sites = [site for site in json.loads(done.stdout)["site"] if site["@name"] == env.app_url]
    if not sites:
        raise CheckError(t("ZAP could not scan any page of the app."))
    alerts = [alert for site in sites for alert in site["alerts"]]
    found += zap_findings(alerts, env.app_url)
    notes = len(alerts) - len(found)
    return t(
        "Active scan for at most {minutes} minutes, plus {count} notes that are not problems",
        minutes=minutes,
        count=notes,
    )


def zap_findings(alerts: list[dict], base: str) -> list[Finding]:
    risks = {"3": Severity.HIGH, "2": Severity.MEDIUM, "1": Severity.LOW}
    findings = []
    for alert in alerts:
        severity = risks.get(alert["riskcode"])
        if not severity:
            continue
        # Drop the part after ?, because it can contain data that ZAP sent.
        places = {
            f"{item['method']} {item['uri'].removeprefix(base).split('?')[0] or '/'}"
            for item in alert["instances"]
        }
        findings.append(
            Finding(
                tools=[ZAP],
                rule=f"zap/{alert['alertRef']}",
                title=alert["name"],
                message=_plain(alert["desc"])
                + " "
                + t("Seen at: {places}.", places=", ".join(sorted(places)[:5])),
                severity=severity,
                group=Group.SECURITY,
                cwe=[f"CWE-{alert['cweid']}"] if int(alert.get("cweid") or 0) > 0 else [],
                fix=_plain(alert["solution"]),
                reference=f"https://www.zaproxy.org/docs/alerts/{alert['alertRef']}/",
            )
        )
    return findings


def _plain(html: str) -> str:
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", html)).split())[:600]


# --- Random input


def check_fuzz(env: Environment, found: list[Finding]) -> str:
    before = len(env.app_log())
    seconds = env.profile.fuzz.seconds
    options = env.profile.fuzz.model_dump_json()
    report = _json(env, ["python3", "/kit/run_fuzz.py", options], seconds + 90)
    found += fuzz_findings(report["errors"], env.app_log()[before:])
    if report["tested"] < report["selected"]:
        raise CheckError(
            t(
                "Only {tested} of {total} routes were tested.",
                tested=report["tested"],
                total=report["selected"],
            )
        )
    note = t(
        "{count} random requests to {routes} routes", count=report["cases"], routes=report["tested"]
    )
    if crashed := crashed_routes(report["errors"]):
        note += ". " + t("Returned 5xx: {routes}", routes=", ".join(crashed))
    return note


def crashed_routes(errors: dict[str, dict[str, int]]) -> list[str]:
    # An app returns 501 (not supported) and 503 (disabled or busy) on purpose.
    return sorted(route for route, codes in errors.items() if set(codes) - {"501", "503"})


def fuzz_findings(errors: dict[str, dict[str, int]], log: str) -> list[Finding]:
    """Group by the line of code that fails, because one bug often breaks many routes."""
    crashed = crashed_routes(errors)
    if not crashed:
        return []
    common = {
        "tools": [FUZZ], "severity": Severity.LOW, "status": Status.CONFIRMED,
        "group": Group.QUALITY, "cwe": ["CWE-248"],
        "title": t("Unexpected input makes the app return error 500"),
        "fix": t("Validate the input first and return 4xx."),
    }  # fmt: skip
    places = crash_places(log)
    if not places:
        message = t("These routes returned 5xx: {routes}.", routes=", ".join(crashed))
        return [Finding(rule="fuzz/server-error", message=message, **common)]
    return [
        Finding(
            rule=f"fuzz/{error}", path=path, line=line,
            message=t("Unhandled {error}, happened {count} times. The affected routes are in the "
                "tool table at the end of the report.", error=error, count=count),
            **common,
        )
        for (error, path, line), count in places.most_common()
    ]  # fmt: skip


def crash_places(log: str) -> Counter[tuple[str, str, int]]:
    """The error type and the last line of project code in each traceback."""
    places: Counter[tuple[str, str, int]] = Counter()
    frame = None
    for line in log.splitlines():
        if line.lstrip().startswith("Traceback (most recent call last)"):
            frame = None
        elif match := FRAME.search(line):
            frame = match[1], int(match[2])
        elif frame and (match := RAISED.match(line)):
            places[(match[1], *frame)] += 1
            frame = None
    return places


CHECKS = {
    ACCESS: check_access,
    RULES: _rules("rules", RULES),
    BROWSER: _rules("browser", BROWSER),
    LOAD: check_load,
    AFTER_LOAD: _rules("load_check", AFTER_LOAD),
    ZAP: check_zap,
    FUZZ: check_fuzz,
}
