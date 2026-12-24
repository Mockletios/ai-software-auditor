"""Gọi mọi route trong OpenAPI bằng khách vãng lai và người dùng thường."""

import json
import re
import sys
import uuid

from audit_kit import client

sys.path.insert(0, "/profile")
from actors import tokens  # noqa: E402

METHODS = {"get", "post", "put", "patch", "delete"}


def concrete(path, operation, shared):
    types = {
        item["name"]: item.get("schema", {}).get("type")
        for item in [*shared, *operation.get("parameters", [])]
        if item.get("in") == "path"
    }
    return re.sub(
        r"\{([^}:]+)[^}]*\}",
        lambda m: "1" if types.get(m.group(1)) == "integer" else str(uuid.uuid4()),
        path,
    )


def main():
    access = json.loads(sys.argv[1])
    with open("/work/openapi.json", encoding="utf-8") as file:
        paths = json.load(file)["paths"]
    who = tokens()
    anonymous, user = client(), client(token=who["user"])
    report = {"checked": 0, "public": [], "problems": []}

    def call(role, http, method, path, url):
        report["checked"] += 1
        status = http.request(method, url, json={} if method != "GET" else None).status_code
        if status not in (401, 403):
            report["problems"].append({"role": role, "route": f"{method} {path}", "status": status})

    for path, item in paths.items():
        for name, operation in item.items():
            if name not in METHODS:
                continue
            method, url = name.upper(), concrete(path, operation, item.get("parameters", []))
            route = f"{method} {path}"
            if route in access["public"]:
                report["public"].append(route)
                continue
            call("anonymous", anonymous, method, path, url)
            if any(re.search(rule, path) for rule in access["admin"]):
                call("user", user, method, path, url)
    # Nếu phiên thử đã chết giữa chừng thì kết quả 401 ở trên không chứng minh được gì.
    # Route này phải phân biệt được hai loại người gọi, nếu không nó cũng không chứng minh được gì.
    report["session_alive"] = (
        user.get(access["whoami"]).status_code == 200
        and anonymous.get(access["whoami"]).status_code != 200
    )
    print(json.dumps(report))


main()
