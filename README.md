# AI Software Auditor

**English** · [Tiếng Việt](README.vi.md)

A command line tool that checks the quality and security of a software project and writes an HTML report.
It runs several open source scanners in a locked-down container, merges duplicate findings, and says
clearly what it could **not** check instead of staying silent.

| Mode | Needs | Checks |
| --- | --- | --- |
| Read the source | A folder, a ZIP file or a GitHub address | Vulnerabilities, secrets, dependencies with CVEs, programming errors, Dockerfile, nginx, systemd |
| Run the app | A [profile](profiles/README.md) that you write | Access control, business rules, browser, load, web vulnerabilities, random input |
| Server | The output of [`server_check.sh`](scripts/server_check.sh) | Updates, accounts, SSH, firewall, open ports, services that run as root |
| AI review | A Claude API key, off by default | Reads each finding again to point out false alarms |

Documentation:

- [User guide](docs/guide.md): installing, the first scan, reading the report, CI, troubleshooting.
- [How it works](docs/how-it-works.md): every step from the source to the report.
- [List of checks](docs/checks.md): what each check looks for, how, and what it cannot find.
- [Writing a profile](profiles/README.md): how to test your own running app, step by step.

## Quick start

You need Python 3.11 or later, Git, and Docker running. On Windows use Docker Desktop with WSL2.

```
git clone https://github.com/Mockletios/ai-software-auditor
cd ai-software-auditor
python -m venv .venv
.venv\Scripts\activate          # Linux, macOS: source .venv/bin/activate
pip install -e .
auditor setup                   # builds the tool image, downloads CVE data
auditor scan samples/vulnerable-shop
```

Open `audit-results/vulnerable-shop-<time>/report.html`. This sample project has bugs built in, so the
right result is "Do not release". Then scan your own project:

```
auditor scan C:\dev\my-app
```

Add `--lang vi` for reports and messages in Vietnamese.

## Know the limits

- A report without serious findings does **not** mean that the software is safe. It only covers the rows
  marked "Yes" in the table of checks. It does not replace a security reviewer.
- Only scan software that is yours or that you have permission to test.
- When it only reads the source, the auditor never runs the project's code. With `--profile` the project's
  code **does run** in containers, so use it only with projects that you trust.
- Do not run the auditor on a production server. Testing a running app supports web apps with OpenAPI,
  Bearer token login and a PostgreSQL database.
- The scores are a convention for comparing scans, not a certificate.

## License

The code in this repo is under [Apache-2.0](LICENSE). The tools it calls have their own licenses. They are
not in this repo, `auditor setup` downloads them to your machine.

| Tool | License |
| --- | --- |
| Trivy, ZAP, Playwright | Apache-2.0 |
| Gitleaks, Ruff, ESLint, Schemathesis | MIT |
| Gixy (gixy-ng), Hypothesis | MPL-2.0 |
| Semgrep | LGPL-2.1 |
| k6 | AGPL-3.0 |
| Semgrep's rules | [Semgrep Rules License](https://semgrep.dev/legal/rules-license), not open source |

**About Semgrep's rules:** you may only use them for your own internal work. You may not distribute them or
offer them to others as a service. So do not push the image `security-audit-tools:local` to a public
registry, and do not run a code scanning service for customers with these rules.

## Development

Read [CONTRIBUTING.md](CONTRIBUTING.md) before you send a change. Report vulnerabilities as described in
[SECURITY.md](SECURITY.md).

| Folder | Content |
| --- | --- |
| [`src/auditor`](src/auditor/README.md) | The program |
| [`src/auditor/adapters`](src/auditor/adapters/README.md) | One adapter for each scanner |
| [`src/auditor/live`](src/auditor/live/README.md) | Runs an app in an isolated copy |
| [`profiles`](profiles/README.md) | How to write a profile, and a place for yours |
| [`reviewed`](reviewed/README.md) | A place for your lists of reviewed findings |
| [`docker`](docker/README.md) | The images with the tools |
| [`samples`](samples/README.md) | Sample projects with bugs built in |
| [`tests`](tests/README.md) | Tests |
| [`docs`](docs) | Guide, how it works, list of checks, and `vi/` with the Vietnamese versions |
| `scripts` | `server_check.sh` checks a server, `sync.py` syncs with GitHub, `check_changelog.py` runs in CI |

## Changelog

- 2026-12-25 · PR #1 · Version 0.8.0: English is the default for reports, messages and docs. `--lang vi` keeps Vietnamese reports, and the user docs are still available in Vietnamese (`README.vi.md`, `docs/vi/`). `server_check.sh` now prints English
- 2026-12-24 · Version 0.7.0: first open source version, with docs and a general server check script (`docs/`, `scripts/server_check.sh`)
