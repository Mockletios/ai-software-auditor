"""Chạy từng nhóm kiểm thử trên bản sao và đổi kết quả thành cảnh báo chung."""

from __future__ import annotations

import json
import re
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from html import unescape
from pathlib import Path

from auditor.live.environment import KIT, ZAP_IMAGE, Environment
from auditor.live.profile import Load, Profile
from auditor.models import Finding, Group, RunState, Severity, Status, ToolRun
from auditor.sandbox import SandboxError

ACCESS, RULES, BROWSER, FUZZ = "Phân quyền API", "Quy tắc nghiệp vụ", "Playwright", "Schemathesis"
LOAD, AFTER_LOAD, ZAP = "k6", "Dữ liệu sau khi thử tải", "ZAP"
FRAME = re.compile(r'File "/src/([^"]+)", line (\d+)')
ROLES = {"anonymous": "khách chưa đăng nhập", "user": "người dùng thường"}
RAISED = re.compile(r"^((?:\w+\.)*[A-Z]\w+)(?::|$)")


class CheckError(Exception):
    """Nhóm kiểm thử không chạy trọn vẹn, nên không được ghi là đã kiểm tra."""


@dataclass
class LiveResult:
    runs: list[ToolRun] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)


def run(
    source: Path, profile: Profile, *, runtime: str, progress: Callable[[str], None]
) -> LiveResult:
    result = LiveResult()
    progress("Dựng bản sao của ứng dụng")
    try:
        with Environment(source, profile, runtime=runtime) as env:
            for tool, check in CHECKS.items():
                step, found = _step(tool, check, env)
                result.runs.append(step)
                result.findings += found
                progress(f"{tool}: {step.state.value}, {step.count} cảnh báo")
    except SandboxError as error:
        done = {step.tool for step in result.runs}
        note = f"Bản sao của ứng dụng không chạy được: {error}"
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
            raise CheckError("Ứng dụng đã tắt trong lúc kiểm tra.")
    except (CheckError, SandboxError) as error:
        state, note = RunState.FAILED, str(error)
    except (AttributeError, KeyError, TypeError, ValueError) as error:
        state, note = RunState.FAILED, f"Định dạng kết quả không như mong đợi: {error!r}"
    seconds = round(time.monotonic() - started, 1)
    return ToolRun(tool=tool, state=state, note=note, seconds=seconds, count=len(found)), found


def _json(env: Environment, args: list[str], timeout: int):
    done = env.run(args, timeout=timeout)
    if done.returncode != 0:
        raise CheckError(f"Kết thúc với mã {done.returncode}. {done.stderr.strip()[-500:]}")
    return json.loads(done.stdout)


# --- Phân quyền


def check_access(env: Environment, found: list[Finding]) -> str:
    access = env.profile.access
    if not access.whoami:
        raise CheckError(
            "Hồ sơ thiếu whoami nên không biết phiên đăng nhập thử có hoạt động không."
        )
    report = _json(env, ["python3", "/kit/run_access.py", access.model_dump_json()], 180)
    found += access_findings(report)
    if not report["session_alive"]:
        raise CheckError(
            "Route whoami không phân biệt được người đã đăng nhập, nên kết quả không đủ tin cậy."
        )
    if not report["checked"]:
        raise CheckError("Không có route nào để kiểm tra.")
    opened = len(report["public"])
    return f"{report['checked']} lượt gọi, {opened} route mở có chủ ý theo hồ sơ"


def access_findings(report: dict) -> list[Finding]:
    findings = []
    for problem in report["problems"]:
        status, role, route = problem["status"], ROLES[problem["role"]], problem["route"]
        opened = 200 <= status < 300
        message = f"{role.capitalize()} gọi {route} và nhận {status}, đúng ra phải là 401 hoặc 403."
        if not opened:
            message += " Yêu cầu đã đi qua bước kiểm tra quyền trước khi bị dừng vì lý do khác."
        findings.append(
            Finding(
                tools=[ACCESS],
                rule=f"access/{problem['role']}/{route.replace(' ', '-')}",
                title=f"Route không chặn {role}",
                message=message,
                severity=Severity.HIGH if opened else Severity.MEDIUM,
                status=Status.CONFIRMED if opened else Status.SUSPECTED,
                group=Group.SECURITY,
                cwe=["CWE-862"],
                evidence=f"{route} -> {status}",
                fix="Kiểm tra quyền trước khi xử lý. Nếu route mở có chủ ý, thêm vào mục public "
                "của hồ sơ.",
            )
        )
    return findings


# --- Quy tắc và trình duyệt


def _rules(module: str, tool: str):
    def check(env: Environment, found: list[Finding]) -> str:
        if not env.profile.file(f"{module}.py").is_file():
            raise CheckError(f"Hồ sơ không có file {module}.py.")
        results = _json(env, ["python3", "/kit/run_rules.py", module], 600)
        found += rule_findings(results, tool)
        if not results:
            raise CheckError(f"File {module}.py không có quy tắc nào.")
        if broken := [item for item in results if item["state"] == "error"]:
            names = "; ".join(f"{item['title']} ({item['detail']})" for item in broken)
            raise CheckError(f"{len(broken)} trong {len(results)} quy tắc không chạy được: {names}")
        kept = sum(item["state"] == "passed" for item in results)
        return f"{kept} trong {len(results)} quy tắc đạt"

    return check


def rule_findings(results: list[dict], tool: str) -> list[Finding]:
    return [
        Finding(
            tools=[tool],
            rule=f"rule/{item['id']}",
            title=item["title"],
            message=f"Quy tắc này bị vi phạm khi thử trên bản sao. {item['detail']}",
            severity=Severity(item["severity"]),
            status=Status.CONFIRMED,
            group=Group(item["group"]),
            cwe=[item["cwe"]] if item["cwe"] else [],
            fix=item["fix"],
        )
        for item in results
        if item["state"] == "failed"
    ]


# --- Thử tải


def check_load(env: Environment, found: list[Finding]) -> str:
    if not env.profile.file("load.js").is_file():
        raise CheckError("Hồ sơ không có file load.js.")
    limits = env.profile.load
    options = limits.model_dump() | {"ready": env.profile.app.ready}
    command = ["python3", "/kit/run_load.py", json.dumps(options)]
    report = _json(env, command, limits.seconds + 180)
    metrics = report["metrics"]
    if not metrics["http_reqs"]["count"]:
        raise CheckError("k6 không gửi được yêu cầu nào.")
    found += load_findings(report, limits)
    lost, kept = _writes(metrics)
    if not lost + kept:
        raise CheckError("load.js không đọc lại dữ liệu đã ghi nên chưa biết có mất dữ liệu không.")
    times, back = metrics["http_req_duration"], report["recovery"]
    recovered = "chưa trở lại bình thường" if back is None else f"hồi phục sau {back} giây"
    return (
        f"{limits.users} người dùng cùng lúc trong {limits.seconds} giây, "
        f"{metrics['http_reqs']['rate']:.0f} yêu cầu mỗi giây. p95 {times['p(95)']:.0f} ms, "
        f"p99 {times['p(99)']:.0f} ms, lỗi {metrics['http_req_failed']['value']:.2%}, "
        f"mất {lost} trong {lost + kept} lần ghi, {recovered}. "
        "Đo trên máy chạy audit, không phải máy chủ thật"
    )


def _writes(metrics: dict) -> tuple[int, int]:
    names = ("audit_lost_writes", "audit_kept_writes")
    lost, kept = (round(metrics.get(name, {}).get("count", 0)) for name in names)
    return lost, kept


def load_findings(report: dict, limits: Load) -> list[Finding]:
    metrics = report["metrics"]
    slow, failed = metrics["http_req_duration"]["p(95)"], metrics["http_req_failed"]["value"]
    lost, _ = _writes(metrics)
    # Tốc độ phụ thuộc máy chạy audit nên chỉ là nghi ngờ. Mất dữ liệu thì không.
    problems = [
        (lost > 0, "lost-writes", "Mất dữ liệu khi nhiều người dùng cùng lúc", Severity.CRITICAL,
         Status.CONFIRMED, f"{lost} lần ghi được báo thành công nhưng đọc lại không thấy."),
        (failed > limits.error_rate, "errors", "Tỷ lệ lỗi cao khi có tải", Severity.HIGH,
         Status.SUSPECTED, f"{failed:.2%} yêu cầu bị lỗi, mức cho phép {limits.error_rate:.2%}."),
        (slow > limits.p95_ms, "slow", "Phản hồi chậm khi có tải", Severity.MEDIUM,
         Status.SUSPECTED, f"p95 là {slow:.0f} ms, mức cho phép {limits.p95_ms} ms."),
        (report["recovery"] is None, "recovery", "Không trở lại bình thường sau khi hết tải",
         Severity.HIGH, Status.SUSPECTED, "Sau 60 giây ứng dụng vẫn chậm hoặc lỗi."),
    ]  # fmt: skip
    return [
        Finding(
            tools=[LOAD],
            rule=f"load/{name}",
            title=title,
            message=f"{message} Thử với {limits.users} người dùng cùng lúc trên bản sao.",
            severity=severity,
            status=status,
            group=Group.PERFORMANCE,
        )
        for wrong, name, title, severity, status, message in problems
        if wrong
    ]


# --- Quét web


def check_zap(env: Environment, found: list[Finding]) -> str:
    code = (
        "import sys; sys.path[:0] = ['/kit', '/profile']; "
        "from actors import tokens; print(tokens()['user'])"
    )
    token = env.run(["python3", "-c", code])
    if token.returncode != 0:
        raise CheckError("Không đăng nhập được vào bản sao để quét.")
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
    # Mã 2 là quét xong nhưng có lưu ý.
    script = (
        "/zap/zap.sh -cmd -silent -dir /tmp/zap -autorun /work/zap.yaml >/tmp/log 2>&1; code=$?; "
        "[ $code = 0 ] || [ $code = 2 ] || { tail -c 1500 /tmp/log >&2; exit 1; }; "
        "cat /tmp/zap.json"
    )
    home = {"HOME": "/tmp"}  # noqa: S108
    done = env.run(["sh", "-c", script], timeout=minutes * 60 + 300, image=ZAP_IMAGE, env=home)
    if done.returncode != 0:
        raise CheckError(f"ZAP lỗi. {done.stderr.strip()[-500:]}")
    sites = [site for site in json.loads(done.stdout)["site"] if site["@name"] == env.app_url]
    if not sites:
        raise CheckError("ZAP không quét được trang nào của ứng dụng.")
    alerts = [alert for site in sites for alert in site["alerts"]]
    found += zap_findings(alerts, env.app_url)
    notes = len(alerts) - len(found)
    return f"Quét chủ động tối đa {minutes} phút, thêm {notes} ghi chú không phải lỗi"


def zap_findings(alerts: list[dict], base: str) -> list[Finding]:
    risks = {"3": Severity.HIGH, "2": Severity.MEDIUM, "1": Severity.LOW}
    findings = []
    for alert in alerts:
        severity = risks.get(alert["riskcode"])
        if not severity:
            continue
        # Bỏ phần sau dấu ? vì có thể chứa dữ liệu mà ZAP gửi đi.
        places = {
            f"{item['method']} {item['uri'].removeprefix(base).split('?')[0] or '/'}"
            for item in alert["instances"]
        }
        findings.append(
            Finding(
                tools=[ZAP],
                rule=f"zap/{alert['alertRef']}",
                title=alert["name"],
                message=f"{_plain(alert['desc'])} Thấy ở: {', '.join(sorted(places)[:5])}.",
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


# --- Dữ liệu ngẫu nhiên


def check_fuzz(env: Environment, found: list[Finding]) -> str:
    before = len(env.app_log())
    seconds = env.profile.fuzz.seconds
    options = env.profile.fuzz.model_dump_json()
    report = _json(env, ["python3", "/kit/run_fuzz.py", options], seconds + 90)
    found += fuzz_findings(report["errors"], env.app_log()[before:])
    if report["tested"] < report["selected"]:
        raise CheckError(f"Mới thử được {report['tested']} trong {report['selected']} route.")
    note = f"{report['cases']} yêu cầu ngẫu nhiên vào {report['tested']} route"
    if crashed := crashed_routes(report["errors"]):
        note += f". Trả về lỗi 5xx: {', '.join(crashed)}"
    return note


def crashed_routes(errors: dict[str, dict[str, int]]) -> list[str]:
    # Ứng dụng chủ động trả về 501 (không hỗ trợ) và 503 (chưa bật hoặc đang bận).
    return sorted(route for route, codes in errors.items() if set(codes) - {"501", "503"})


def fuzz_findings(errors: dict[str, dict[str, int]], log: str) -> list[Finding]:
    """Gộp theo dòng code gây lỗi, vì một lỗi thường làm hỏng nhiều route."""
    crashed = crashed_routes(errors)
    if not crashed:
        return []
    common = {
        "tools": [FUZZ], "severity": Severity.LOW, "status": Status.CONFIRMED,
        "group": Group.QUALITY, "cwe": ["CWE-248"],
        "title": "Dữ liệu lạ làm ứng dụng trả về lỗi 500",
        "fix": "Kiểm tra dữ liệu ở đầu vào và trả về 4xx.",
    }  # fmt: skip
    places = crash_places(log)
    if not places:
        message = f"Các route trả về lỗi 5xx: {', '.join(crashed)}."
        return [Finding(rule="fuzz/server-error", message=message, **common)]
    return [
        Finding(
            rule=f"fuzz/{error}", path=path, line=line,
            message=f"{error} không được xử lý, xảy ra {count} lần. "
            "Các route bị lỗi nằm trong bảng công cụ cuối báo cáo.",
            **common,
        )
        for (error, path, line), count in places.most_common()
    ]  # fmt: skip


def crash_places(log: str) -> Counter[tuple[str, str, int]]:
    """Loại lỗi và dòng code cuối cùng của dự án trong mỗi traceback."""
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
