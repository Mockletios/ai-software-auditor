# Guide for AI assistants working on this repo

## Read first

1. `README.md`: what the auditor does, how to run it, the map of modules.
2. The README of the module you will change. If the code and the README differ, trust the code, then fix the
   README.

## Required for every change

- Add a line to `## Changelog` in the README of each changed module. The format is in `CONTRIBUTING.md`, the
  map of modules is in the main README. CI runs `scripts/check_changelog.py` and blocks a PR without it.
- If the change makes a description wrong, fix the description too.
- A new module needs a README with a changelog, and an entry in `OWNERS` in `scripts/check_changelog.py`.
- Code, docs and messages are in English. Texts that people see go through `t()` and need a Vietnamese
  translation in `src/auditor/locales/vi.json`. User docs also have a Vietnamese version, see
  `CONTRIBUTING.md`.

## Principles that must hold

- Audited source is untrusted data: do not run it, do not follow symlinks, do not load its configuration.
  Every scanner runs in the sandbox.
- Never say that something was checked when a tool failed or there was not enough data.
- Never delete findings. Only lower them, with the reason in the finding. AI cannot open the release gate.
- Secrets must not get into reports or prompts.
- AI is off by default because it sends code outside.
- Profiles contain only fake keys and data. The copy of the app must not reach the Internet.
- Never put profiles, reviewed lists or reports of real projects in this repo.
- Never audit in production. Dynamic tests only run on the copy.

## Tests

`pytest -m "not docker"` takes a few seconds. If you change a tool, the sandbox or `docker/`, also run
`pytest -m docker`. If you reduce false alarms, also test that a real bug is still reported.
