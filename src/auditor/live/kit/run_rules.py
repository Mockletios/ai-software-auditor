"""Runs one rule file of the profile and prints the results as JSON."""

import importlib
import json
import sys

import audit_kit

sys.path.insert(0, "/profile")
name = sys.argv[1]
importlib.import_module(name)
# This file may reuse functions of another rule file, but only its own rules run.
print(json.dumps(audit_kit.run_all([r for r in audit_kit.RULES if r[0].__module__ == name])))
