# List of checks

**English** · [Tiếng Việt](vi/kiem-tra.md)

The first column has the names used in the "What was checked" table of the report.

## Reading the source

| Row | Tool | What it checks and how | What it cannot find |
| --- | --- | --- | --- |
| Vulnerabilities in the source code | Semgrep | Compares the code with security and correctness rules: SQL injection, command injection, XSS, reading arbitrary files, weak encryption, unsafe deserialization. Python, JavaScript, TypeScript, Go, Java, Kotlin, PHP, Ruby, Rust, C#, C, Scala, Swift, Bash | Logic errors specific to your app, data that flows through several files |
| Leaked secrets | Gitleaks | Looks for API keys, tokens and private keys in the current files and in every old commit | Passwords without a recognisable format. Whether a key still works |
| Vulnerable dependencies | Trivy | Looks up the versions in lock files in the CVE data. Groups all CVEs of a dependency into one finding, with the fixed version | Dependencies without a pinned version. Whether your code calls the vulnerable part |
| Programming errors, dead code, complex code | Ruff, ESLint | Undefined variables, unused variables and imports, broken syntax, `eval`, functions with too many branches | Languages other than Python, JavaScript and TypeScript. The folders `build` and `dist`, and `.min.js` files |
| Dockerfile | Trivy | Running as root, `latest` images, no HEALTHCHECK. Terraform and Kubernetes files are scanned too, if there are any | What is inside a built image |
| nginx configuration | Gixy | `alias` paths that expose other files, header injection, showing the version | `include` files outside the source |
| systemd files | Auditor | Services that run as root, or without `NoNewPrivileges`, `ProtectSystem`, `PrivateTmp` | Extra configuration that is only on the server |

Severity of a finding:

- Semgrep: ERROR is High, WARNING is Medium, INFO is Low. Rules that are less certain or unlikely to matter are
  lowered one level, unless the impact is serious. Rules that only suggest reading the code again are Medium at
  most.
- Gitleaks: High. A string that only looks like a key is Medium when it is in test code. A key in the exact
  format of a provider stays High, even in tests.
- Trivy: the severity of the CVE.
- Ruff, ESLint: errors that break the program and suspicious security rules are Medium, the rest is Low.
- Other findings in test code are lowered to Low.
- Python SQL that is put together from strings is lowered to Low when the auditor can follow every assignment
  and all parts are constants in the code. When it is not certain, the severity stays.

## Testing a running app (`--profile`)

| Row | How | What counts as a finding |
| --- | --- | --- |
| Login and access control in the running app | Calls every OpenAPI route without login, and every admin route as an ordinary user. Route parameters are filled with the number 1 or a random UUID | A route that answers with something other than 401 or 403 and is not listed in `public`. 2xx is High. Anything else is Medium, because the request passed the access check |
| Business rules | Runs each function in your `rules.py` | A false `expect`. You set the severity |
| Workflows in a browser | Runs `browser.py` in real Chromium, over HTTPS with a fake domain | A false `expect`, for example because a page has a JavaScript error or a 5xx response |
| Behaviour under load | k6 ramps up to the number of users in the profile. Measures p95, p99, the error rate and the time to recover | Above `p95_ms` or `error_rate`, or not recovered after 60 seconds |
| No duplicated or lost data under load | `load.js` reads back what it just wrote. `load_check.py` sends many identical requests at once | A write that was reported as successful but cannot be read back is Critical |
| Web vulnerability scan from outside | ZAP goes through the pages and routes, then tries attacks such as XSS and command injection, as an ordinary user | The severity comes from ZAP. Informational notes are not findings |
| API with unexpected input | Schemathesis sends random and boundary values to every OpenAPI route | A 5xx response, except 501 and 503. The finding points to the line of code that failed, taken from the log |

It cannot check: routes that are not in OpenAPI, apps that only support cookie or Basic login (ZAP and
Schemathesis use a Bearer token), WebSocket, whether users can see each other's data unless you write a rule
for it, and the speed of the real server.

## Server (`--server-report`)

| Section of `server_check.sh` | FAIL, becomes High | WARN, becomes Medium |
| --- | --- | --- |
| System updates (Debian, Ubuntu) | Security updates are not installed | A reboot is needed |
| Accounts and sudo | UID 0 other than root, accounts without a password | `NOPASSWD` sudo rules |
| SSH | Root can log in with a password, empty passwords are accepted | Passwords are accepted, root can log in with a key, X11Forwarding is on |
| Firewall and password guessing | | No firewall found, no fail2ban while SSH accepts passwords |
| Open ports | A database or Docker listens on a public address without a firewall | The same, with a firewall |
| Services that run as root | | Added services in `/etc/systemd/system` that run as root |
| Docker | | Containers that are `privileged` or can use `docker.sock` |
| File permissions of the app | Every account can read `.env` or keys | Every account can change files |

The script does not check the hosting provider's firewall, each rule of the local firewall, backups, TLS
certificates, or malware.

## How the auditor itself is tested

| Test | What it shows |
| --- | --- |
| [`vulnerable-shop`](../samples/vulnerable-shop) has 18 bugs built in | Missing one bug in [`expected_findings.json`](../tests/expected_findings.json) fails the test |
| [`live-shop`](../samples/live-shop) has 8 bugs built in | Testing a running app finds them all, and reports nothing on the fixed version (`FIXED=1`) |
| `tests/test_docker.py` | The real container has no network, cannot write to the source, and cannot see secrets of the machine |
| `tests/test_live_docker.py` | The copy cannot reach the Internet and is deleted completely afterwards |
| `tests/test_triage.py` | Each way of lowering a finding also has a test in which a real bug must stay |

These tests show that the auditor finds known bugs. They do not show that it finds every bug.
