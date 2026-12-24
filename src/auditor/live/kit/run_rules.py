"""Chạy một file quy tắc trong hồ sơ và in kết quả JSON."""

import importlib
import json
import sys

import audit_kit

sys.path.insert(0, "/profile")
name = sys.argv[1]
importlib.import_module(name)
# File này có thể dùng lại hàm của file quy tắc khác, nhưng chỉ chạy quy tắc của chính nó.
print(json.dumps(audit_kit.run_all([r for r in audit_kit.RULES if r[0].__module__ == name])))
