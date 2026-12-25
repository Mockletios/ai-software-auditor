# adapters

Each scanner is an `Adapter` class: `commands()` gives the commands to run in the sandbox, and `parse()` turns
the output into `Finding` objects. Output that cannot be read must raise an error, never count as clean.

| File | Tool | Notes |
| --- | --- | --- |
| `semgrep.py` | Semgrep | Only security and correctness rules. Less certain rules are lowered one level |
| `gitleaks.py` | Gitleaks | Scans current files and the Git history |
| `trivy.py` | Trivy | Dependencies with CVEs, and Dockerfiles. Skips dependencies without a pinned version |
| `ruff.py` | Ruff | Python |
| `eslint.py` | ESLint | JavaScript, TypeScript |
| `gixy.py` | Gixy | nginx configuration |

To add a tool: write a class, add it to `ALL` in `__init__.py`, install the tool in the image in `docker/`, add
it to `build_coverage` in `pipeline.py`, then add a bug that it finds to `samples/`.

## Changelog

- 2026-12-25 · PR #1 · Findings are in English and can be translated (`gitleaks.py`, `trivy.py`)
- 2026-12-24 · Version 0.7.0: first open source version, with Semgrep, Gitleaks, Trivy, Ruff, ESLint and Gixy
