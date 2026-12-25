# docker

The image `security-audit-tools:local` has all the scanners. `auditor setup` builds it and downloads the CVE
data to the volume `security-audit-trivy`. The image contains Semgrep's rules, which are for internal use only,
so do not push it to a public registry.

| File | Purpose |
| --- | --- |
| `Dockerfile` | Build steps. The base image is pinned by digest |
| `fetch_tools.py` | Downloads Trivy, Gitleaks and Semgrep's rules, checks their SHA-256 |
| `requirements.in`, `requirements.txt` | Python tools, pinned by hash |
| `live/` | A separate image that tests a running app, built with `auditor setup --live` |
| `eslint/` | ESLint with a fixed configuration. The configuration of the audited project is not used |

Scanning this repo itself shows CVEs of `mcp` and `wcmatch`. Semgrep requires exactly those versions. The
auditor does not start Semgrep's MCP server and the container has no network, so this waits for a new version of
Semgrep.

To change the version of a tool: edit it here, run `auditor setup`, then `pytest -m docker`.

## Changelog

- 2026-12-25 · PR #1 · Comments and messages are in English, the tools did not change (`Dockerfile`, `fetch_tools.py`)
- 2026-12-24 · Version 0.7.0: first open source version, with Semgrep 1.190.0, Gitleaks 8.30.1, Trivy 0.77.0, Ruff 0.17.8, ESLint 10.17.0, gixy-ng 0.2.71, Playwright 1.66.1, Schemathesis 4.36.5, Hypothesis 6.177.3, k6 2.4.0, ZAP 2.17.1
