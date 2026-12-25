# tests

| File | What it tests |
| --- | --- |
| `test_core.py` | Detection, masking secrets, merging, scores, AI, the report |
| `test_adapters.py` | Reading the output of each tool |
| `test_triage.py` | Lowering findings without hiding real bugs |
| `test_reviews.py` | The reviewed list does not hide new findings, changed files or serious bugs |
| `test_infrastructure.py` | systemd files and the output of the server check |
| `test_live.py` | Profiles, turning results into findings |
| `test_live_docker.py` | Runs `live-shop` in Docker, needs `auditor setup --live` |
| `test_git_state.py` | The report says so when the source is outdated or the branch is unknown |
| `test_workspace.py` | Takes ZIP files, folders and GitHub repos safely |
| `test_sync.py` | The sync command loses no code |
| `test_docs.py` | READMEs and changelogs are complete |
| `test_i18n.py` | Every text has a Vietnamese translation, ids do not depend on the language |
| `test_docker.py` | The real sandbox, all 18 bugs built in, and `server_check.sh`. Run `auditor setup` first |

`sample.py` puts fake keys together at run time, so the repo has no string that looks like a real secret.

## Changelog

- 2026-12-25 · PR #1 · Tests for translations and for the ids of version 0.7.0 (`test_i18n.py`)
- 2026-12-24 · Version 0.7.0: first open source version. Tests for comments that silence findings and for `server_check.sh` (`test_docker.py`, `test_workspace.py`)
