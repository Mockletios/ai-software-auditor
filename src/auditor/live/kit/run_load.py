"""Runs k6 within the limits of the profile, then measures how long the app takes to recover."""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import httpx

SUMMARY = Path("/tmp/summary.json")  # noqa: S108
RECOVERY_LIMIT = 60


def quick(http, path):
    started = time.monotonic()
    try:
        ok = http.get(path).status_code == 200
    except httpx.HTTPError:
        return None
    return time.monotonic() - started if ok else None


def main():
    options = json.loads(sys.argv[1])
    env = {
        **os.environ, "AUDIT_USERS": str(options["users"]),
        "AUDIT_SECONDS": str(options["seconds"]), "HOME": "/tmp",  # noqa: S108
    }  # fmt: skip
    base = os.environ["AUDIT_BASE_URL"]
    with httpx.Client(base_url=base, timeout=10) as http:
        times = [quick(http, options["ready"]) for _ in range(20)]
        if None in times:
            sys.exit("The app did not respond before the load test.")
        normal = sorted(times)[10]
        done = subprocess.run(
            ["k6", "run", "--quiet", "--no-usage-report", "--summary-export", str(SUMMARY),
             "/profile/load.js"],
            capture_output=True, text=True, env=env,
        )  # fmt: skip
        ended = time.monotonic()
        if done.returncode != 0 or not SUMMARY.exists():
            sys.exit((done.stderr or done.stdout)[-1500:])
        # Recovered: 5 responses in a row almost as fast as before the test.
        streak, recovery = 0, None
        while time.monotonic() - ended < RECOVERY_LIMIT:
            taken = quick(http, options["ready"])
            streak = streak + 1 if taken is not None and taken < max(normal * 3, 0.1) else 0
            if streak == 5:
                recovery = round(time.monotonic() - ended, 1)
                break
            time.sleep(0.1)
    metrics = json.loads(SUMMARY.read_text(encoding="utf-8"))["metrics"]
    print(json.dumps({"metrics": metrics, "recovery": recovery}))


main()
