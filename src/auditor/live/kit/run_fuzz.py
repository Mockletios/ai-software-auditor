"""Gửi dữ liệu ngẫu nhiên vào mọi route bằng Schemathesis, với quyền của người dùng thường."""

import json
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, "/profile")
from actors import tokens  # noqa: E402

ERRORS, REPORT = Path("/tmp/errors.jsonl"), Path("/tmp/report.json")  # noqa: S108


def main():
    options = json.loads(sys.argv[1])
    command = [
        "st", "run", "/work/openapi.json", "--url", os.environ["AUDIT_BASE_URL"],
        "--header", f"Authorization: Bearer {tokens()['user']}",
        "--checks", "not_a_server_error", "--phases", "coverage,fuzzing",
        "--max-time", str(options["seconds"]), "--continue-on-failure", "--no-shrink",
        "--workers", "4", "--seed", "1", "--no-color",
        "--report", "json", "--report-json-path", str(REPORT),
    ]  # fmt: skip
    if options["exclude"]:
        command += ["--exclude-path-regex", "|".join(options["exclude"])]
    env = {**os.environ, "SCHEMATHESIS_HOOKS": "hooks"}
    done = subprocess.run(command, capture_output=True, text=True, cwd="/tmp", env=env)  # noqa: S108
    if done.returncode not in (0, 1) or not REPORT.exists():
        sys.exit((done.stderr or done.stdout)[-1500:])
    report = json.loads(REPORT.read_text(encoding="utf-8"))
    routes = {}
    for line in ERRORS.read_text(encoding="utf-8").splitlines() if ERRORS.exists() else []:
        route, status = json.loads(line)
        routes.setdefault(route, {}).setdefault(str(status), 0)
        routes[route][str(status)] += 1
    print(
        json.dumps(
            {
                "cases": report["test_cases"]["generated"],
                "tested": report["operations"]["tested"],
                "selected": report["operations"]["selected"],
                "errors": routes,
            }
        )
    )


main()
