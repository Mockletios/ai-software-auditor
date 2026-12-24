"""Bộ hàm cho file rules.py trong hồ sơ dự án. Chạy trong container kiểm thử.

Một quy tắc là một hàm có `@rule`. Dùng `expect` để nêu điều phải đúng. `expect` sai nghĩa là ứng
dụng vi phạm quy tắc. Lỗi khác nghĩa là chưa kiểm tra được, không được tính là đạt.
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
    """Bước chuẩn bị phải thành công, nếu không thì quy tắc chưa được kiểm tra."""
    if response.status_code not in (codes or (200, 201, 202)):
        where = f"{response.request.method} {response.request.url.path}"
        raise RuntimeError(f"{where} trả về {response.status_code}: {response.text[:200]}")
    return response


def client(ip="", token="", **options):
    """Một trình duyệt hoặc thiết bị riêng, có cookie riêng."""
    headers = {}
    if ip:
        headers["X-Forwarded-For"] = ip
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return httpx.Client(base_url=BASE_URL, headers=headers, timeout=30, **options)


def stub(host):
    """Kết nối tới dịch vụ ngoài giả lập."""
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
        except Exception as error:  # noqa: BLE001 - một quy tắc lỗi không được dừng các quy tắc khác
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
