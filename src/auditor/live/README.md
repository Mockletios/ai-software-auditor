# live

Tests the running app in an isolated copy, only with `scan --profile`. The copy has an empty database, fake
external services and the app itself, in a Docker network without Internet. No container opens a port on the
host, and everything is deleted at the end.

| File | Purpose |
| --- | --- |
| `profile.py` | Reads and validates `profile.toml` |
| `environment.py` | Builds the copy, runs commands in the private network, then deletes it |
| `checks.py` | Runs each group of tests and turns the results into findings |
| `kit/` | Code that runs inside the test container. Its messages are in English only |

Order of the tests:

1. **API access control**: calls every OpenAPI route as a visitor without login, and every admin route as an
   ordinary user. A route must answer 401 or 403, unless the profile lists it in `public`.
2. **Business rules**: the `@rule` functions in the profile's `rules.py`.
3. **Playwright**: the `@rule` functions in `browser.py`, with a real browser over HTTPS.
4. **k6**: runs `load.js` with the number of users and the time in the profile. Measures p95, p99, the error
   rate and the time to recover, and reads back what was written. The maximum is 200 users and 10 minutes.
5. **Data after the load test**: the `@rule` functions in `load_check.py`, with many simultaneous requests.
6. **ZAP**: looks for web vulnerabilities with passive and active scans, as an ordinary user.
7. **Schemathesis**: sends random data to every route. Runs last because it leaves junk in the database.

A false `expect` means that the app broke the rule. Any other error while a rule runs means that the rule could
not be checked, and the whole group is marked "Failed". Error messages of the app are not copied to the report,
because they can contain data.

Building the image of the app is the only step with network. It only receives the files listed in
`copy_files`, usually dependency files, not the project's code.

## Changelog

- 2026-12-25 · PR #1 · Findings and messages are in English and can be translated (`checks.py`, `environment.py`, `profile.py`)
- 2026-12-24 · Version 0.7.0: first open source version. The access control test fails when `whoami` does not recognise a signed-in user, `copy_files` keeps the folders (`checks.py`, `environment.py`, `kit/run_access.py`)
