# auditor

The Python package that takes source code, scans it in a sandbox and writes a report. `pipeline.py` has the
flow:

take the source → detect → scan → merge → lower severity by context → test the running app (with a profile) → compare with the reviewed list → AI (if on) → score → report

| File | Purpose |
| --- | --- |
| `cli.py` | The commands `setup`, `update`, `scan`, `review`, `confirm`, and exit codes |
| `pipeline.py` | Connects the steps, lists what was checked |
| `workspace.py` | Copies a folder, ZIP or GitHub repo to a temporary folder, with limits, and drops what the project uses to silence findings |
| `detect.py` | Finds languages, frameworks, and dependencies without a pinned version |
| `git_state.py` | Branch, commit and how many commits of the main branch are missing, read in the sandbox |
| `sandbox.py` | Runs containers without network or privileges |
| `live/` | Runs the app in an isolated copy, see [its README](live/README.md) |
| `systemd.py` | Services that run as root or lack protections |
| `server_report.py` | Reads the output of the server script, refuses incomplete or old files |
| `adapters/` | One class for each scanner, see [its README](adapters/README.md) |
| `merge.py` | Merges duplicate findings, creates stable ids |
| `triage.py` | Lowers findings in test code and SQL that only uses constants |
| `constant_sql.py` | Reads the Python syntax tree to see whether SQL contains outside data |
| `reviews.py` | The list of reviewed findings, given by the person who runs the audit |
| `redact.py` | Masks secrets |
| `ai.py` | Claude reviews findings, only with `--ai` |
| `scoring.py` | Conventional scores and the release gate |
| `report.py`, `templates/` | The HTML report |
| `sarif.py` | Writes SARIF |
| `i18n.py`, `locales/` | The language of reports and messages. The source text is English |
| `models.py` | Shared data types |

`constant_sql.py` only answers "yes" when it can follow every assignment of a variable. When it is not
certain, the finding keeps its severity. It only understands Python.

Rules and ids of findings are the same in every language, so a reviewed list works with any `--lang`.

## Changelog

- 2026-12-25 · PR #1 · Reports and messages are in English, `--lang vi` or `AUDITOR_LANG=vi` gives Vietnamese. Reviewed lists of version 0.7.0 still match, except findings of the server check, whose ids now come from the English text (`i18n.py`, `locales/vi.json`, `server_report.py`)
- 2026-12-24 · Version 0.7.0: first open source version. Trivy comments that silence findings are ignored, SQL that uses a list changed by another function is no longer lowered, Ruby, Rust, PHP and Gradle dependencies without a lock file count as not checked, IPv6 addresses are masked (`workspace.py`, `constant_sql.py`, `detect.py`, `server_report.py`)
