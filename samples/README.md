# samples

Sample projects with bugs built in, to test that the auditor misses nothing. Do not deploy them.

- [`vulnerable-shop`](vulnerable-shop/README.md): FastAPI, JavaScript, Dockerfile, nginx, 18 bugs.
- [`live-shop`](live-shop/README.md): an app that runs, 8 bugs in access control, unexpected input, load and
  JavaScript.

The bugs of `vulnerable-shop` are listed in `tests/expected_findings.json`.

## Changelog

- 2026-12-25 · PR #1 · Comments and rules are in English, the bugs did not change (`live-shop/`)
- 2026-12-24 · Version 0.7.0: first open source version, with `vulnerable-shop` (18 bugs) and `live-shop` (8 bugs)
