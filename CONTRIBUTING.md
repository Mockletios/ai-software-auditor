# Contributing

Thank you for helping. Issues and pull requests can be in English or Vietnamese. Code, docs and messages in
this repo are in English.

## Setup

```
pip install -e ".[dev]"
ruff check . && ruff format --check .
pytest -m "not docker"          # a few seconds, no Docker needed
auditor setup --live            # once, about 11 GB
pytest -m docker                # when you change tools, the sandbox, docker/ or testing a running app
```

## Rules

- Read the README of the module that you are about to change.
- Every change has a test. If you reduce false alarms, also test that a real bug is still reported.
- Do not weaken the [principles](docs/how-it-works.md#principles). For example: never delete findings, never
  run the project's code when only reading source, never say "checked" when a tool failed.
- Never put source, reports, profiles or keys of a real project in an issue, a pull request or a test.
- Add a line to `## Changelog` in the README of each changed module, newest first:

  ```
  - YYYY-MM-DD · PR #N · What it does or fixes (main file)
  ```

  CI blocks a PR without this line. Changes to `.md` files alone do not need it. For a tiny change in code,
  put `[no-changelog]` in the title of the PR.

## Texts and translations

Write every text that people see in English inside `t("...")`, with values as `{name}`:
`t("Cannot read {path}", path=path)`. Use `mark("...")` for a constant that is translated later. Then add the
Vietnamese text to `src/auditor/locales/vi.json`. A test fails when a translation is missing. If you don't
speak Vietnamese, say so in the pull request and we will translate it.

When you change a user document, change its Vietnamese version too, or mention it in the pull request:

| English | Vietnamese |
| --- | --- |
| `README.md` | `README.vi.md` |
| `docs/guide.md` | `docs/vi/huong-dan.md` |
| `docs/how-it-works.md` | `docs/vi/quy-trinh.md` |
| `docs/checks.md` | `docs/vi/kiem-tra.md` |
| `profiles/README.md` | `docs/vi/viet-ho-so.md` |

To add a language, add `src/auditor/locales/<code>.json`, put its code in `LANGUAGES` in `i18n.py` and its
name in `LANGUAGE_NAMES` in `ai.py`.

## Adding a scanner

1. Write an `Adapter` class in `src/auditor/adapters` and add it to `ALL`.
2. Install the tool in `docker/`, pinned by digest or hash. Add its license to the README.
3. Add it to `build_coverage` in `pipeline.py` and to `docs/checks.md`.
4. Add a bug that it finds to `samples/vulnerable-shop` and `tests/expected_findings.json`.

Your contribution is released under the [Apache-2.0](LICENSE) license.
