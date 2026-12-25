"""Helpers for rules.py in a project's profile. Runs in the test container.

A rule is a function with `@rule`. Use `expect` to state what must be true. A false `expect` means
the app breaks the rule. Any other error means the rule could not be checked, and never counts as
passed.
"""

from __future__ import annotations

import os
import ssl
import traceback

import httpx

BASE_URL = os.environ["AUDIT_BASE_URL"]
RULES = []


class Violation(Exception):
    pass


def rule(title, *, severity="high", cwe="", group="workflow", fix=""):
    def register(function):
        RULES.append((function, title, severity, cwe, group, fix))
        return function

    return register


def expect(condition, message):
    if not condition:
        raise Violation(message)


def need(response, *codes):
    """A preparation step must succeed, otherwise the rule has not been checked."""
    if response.status_code not in (codes or (200, 201, 202)):
        where = f"{response.request.method} {response.request.url.path}"
        raise RuntimeError(f"{where} returned {response.status_code}: {response.text[:200]}")
    return response


def client(ip="", token="", **options):
    """A separate browser or device, with its own cookies."""
    headers = {}
    if ip:
        headers["X-Forwarded-For"] = ip
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return httpx.Client(base_url=BASE_URL, headers=headers, timeout=30, **options)


def stub(host):
    """Connect to a fake external service."""
    context = ssl.create_default_context(cafile="/work/ca.pem")
    return httpx.Client(base_url=f"https://{host}", verify=context, timeout=10)


def run_all(rules=RULES):
    results = []
    for function, title, severity, cwe, group, fix in rules:
        state, detail = "passed", ""
        try:
            function()
        except Violation as error:
            state, detail = "failed", str(error)
        except Exception as error:  # noqa: BLE001 - one failing rule must not stop the others
            place = traceback.extract_tb(error.__traceback__)[-1]
            state, detail = (
                "error",
                f"{type(error).__name__}: {error} ({place.name}:{place.lineno})",
            )
        results.append(
            {
                "id": function.__name__, "title": title, "severity": severity, "cwe": cwe,
                "group": group, "fix": fix, "state": state, "detail": detail[:600],
            }
        )  # fmt: skip
    return results
