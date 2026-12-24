"""Hook của Schemathesis: ghi lại mọi câu trả lời lỗi 5xx theo từng route."""

import json

import schemathesis


@schemathesis.hook
def after_call(context, case, response):
    if response.status_code >= 500:
        route = f"{case.operation.method.upper()} {case.operation.path}"
        with open("/tmp/errors.jsonl", "a", encoding="utf-8") as file:  # noqa: S108
            file.write(json.dumps([route, response.status_code]) + "\n")
