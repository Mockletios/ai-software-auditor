# User guide

**English** · [Tiếng Việt](vi/huong-dan.md)

1. [Installing](#1-installing)
2. [The first scan](#2-the-first-scan)
3. [Reading the report](#3-reading-the-report)
4. [Testing a running app](#4-testing-a-running-app)
5. [Checking a server](#5-checking-a-server)
6. [Reviewed findings](#6-reviewed-findings)
7. [AI review](#7-ai-review)
8. [Using it in CI](#8-using-it-in-ci)
9. [Troubleshooting](#9-troubleshooting)

## 1. Installing

| You need | Notes |
| --- | --- |
| Python 3.11 or later | With `pip` and `venv` |
| Git | To download the repo and to scan GitHub addresses |
| Docker | Windows, macOS: Docker Desktop. Linux: Docker Engine, and your account can run `docker ps` |
| Disk | About 3 GB to read source, about 8 GB more to test a running app |
| RAM | Give Docker 8 GB. Two tools run at a time, and each may use up to 4 GB |

```
git clone https://github.com/Mockletios/ai-software-auditor
cd ai-software-auditor
python -m venv .venv
.venv\Scripts\activate          # Linux, macOS: source .venv/bin/activate
pip install -e .
auditor setup
```

Install it with `pip install -e .` from the repo, because `auditor setup` needs the `docker/` folder.

| Command | When to run it |
| --- | --- |
| `auditor setup` | The first time, and after you update this repo |
| `auditor setup --live` | The same, plus the images that test a running app |
| `auditor update` | Downloads new CVE data. Run it before every important scan |

Reports and messages are in English. For Vietnamese, add `--lang vi` to any command or set the environment
variable `AUDITOR_LANG=vi`. Descriptions written by Semgrep, Trivy, ZAP and the other tools stay in English.

## 2. The first scan

```
auditor scan samples/vulnerable-shop                   # sample project with bugs built in
auditor scan C:\dev\my-app                             # folder
auditor scan source.zip                                # ZIP file
auditor scan https://github.com/owner/repository       # GitHub repo that your machine can download
```

The auditor copies the source to a temporary folder first, so the original does not change. Files that are
not committed are scanned too. If the source lacks commits of the main branch, the report starts with
"Outdated code", so run `git pull` first.

The results are in `audit-results/<project>-<time>/`:

| File | Use |
| --- | --- |
| `report.html` | Read it in a browser |
| `findings.json` | For scripts, and the input of `auditor review` |
| `findings.sarif` | Open it in VS Code or upload it to GitHub code scanning |

These files describe the weak points of your project, so keep them private. Use `-o <folder>` to store them
somewhere else.

| Exit code | Meaning |
| --- | --- |
| `0` | Not blocked. It can still be "Needs review before release" |
| `1` | There are confirmed Critical findings |
| `2` | The audit could not run, for example because Docker is not running |

## 3. Reading the report

Read it in this order:

1. **The release gate** at the top.

   | Result | When |
   | --- | --- |
   | Do not release | There are confirmed Critical findings |
   | Needs review before release | There are Critical or High findings, a tool failed, dependencies have no pinned version, or the code is outdated |
   | Nothing found that blocks the release | None of the above, within the parts that were checked |

2. **What was checked.** "No" means unknown, not passed. The note says why.
3. **Findings to handle.** The most serious come first. Each has its place, the code, a fix, and the tools
   that found it.
4. **The tool table** at the end: which tools finished, failed or did not apply.

| Severity | What to do |
| --- | --- |
| Critical | Fix it before you release |
| High | Look at it now. Revoke a leaked key at the provider first, then remove it from the code |
| Medium | Look at each one. Many are right, some are false alarms |
| Low | Clean up over time, you don't have to fix them all |

**Confirmed** means that a tool has evidence, for example a dependency at exactly a version with a CVE, or a
rule that was broken in the running copy. **Suspected** means that a person needs to read the code.

Each group starts at 100 points. A Critical finding costs 40, High 15, Medium 4 and Low 0.5, and each
severity has a maximum. A group in which nothing was checked has no score.

## 4. Testing a running app

You need `auditor setup --live` and a profile. Try the sample shop first:

```
auditor scan samples/live-shop --profile samples/live-shop/profile
```

The auditor builds a copy on your machine with an empty database and fake accounts, in a Docker network
without Internet, runs seven groups of tests, and deletes the copy. The report must show all 8 bugs listed
in the [README of the sample shop](../samples/live-shop/README.md).

Write a profile for your project with [this guide](../profiles/README.md), then:

```
auditor scan C:\dev\my-app --profile profiles/my-app
```

A profile can be in any folder, for example in a private repo. Its `name` must match the name of the source
folder. **This step runs the project's code**, so use it only with projects that you trust.

The load numbers are those of the machine that runs the audit. Use them to compare scans, not as the speed
of your real server.

## 5. Checking a server

The auditor never connects to a server. An administrator reads a read-only script and runs it on the Linux
server:

```
sudo bash server_check.sh /opt/my-app > server-report.txt
```

The script is [`scripts/server_check.sh`](../scripts/server_check.sh). `/opt/my-app` is optional and checks
the permissions of `.env` files and keys. Copy `server-report.txt` to the machine that runs the auditor:

```
auditor scan C:\dev\my-app --server-report server-report.txt
```

- A file with missing lines is refused. With a file over 30 days old, this row says "No".
- IP addresses are replaced with `[IP]` in the report.
- Sections that the script could not read appear as "Skipped by the script" in the tool table.

You can use your own script if it follows the same format: the first line has a date and time like
`2026-12-24 03:49 UTC`, each section starts with `== Section name ==`, each result starts with `[OK]`,
`[WARN]` or `[FAIL]`, a skipped section has a line that starts with `Skipped`, and the last line has the
right totals, like `FAIL: 0   WARN: 2   OK: 9`. `[FAIL]` becomes High and `[WARN]` becomes Medium.

## 6. Reviewed findings

When a finding does not need a fix, record why, so that next time you only read the new ones:

```
auditor review audit-results/<scan>/findings.json reviewed/my-app.json <id> --reason "..." --by <name>
auditor confirm reviewed/my-app.json --by <name>           # confirm everything that is waiting
auditor confirm reviewed/my-app.json <id> --by <name>      # confirm only this one
auditor scan C:\dev\my-app --reviewed reviewed/my-app.json
```

- The id is shown in each finding of the report. A new judgement always waits for confirmation. `confirm`
  is for the person in charge, do not leave it to an AI.
- Medium and Low findings that were judged move to their own section. High and Critical always stay in the
  main list.
- When the file with the finding changes, the finding returns to the main list with the old reason.
- The list changes neither the scores nor the release gate.

## 7. AI review

AI is off by default because it sends code to an outside service. To install and use it:

```
pip install -e ".[ai]"
ant auth login   # or set ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart
auditor scan C:\dev\my-app --ai --ai-max-tokens 200000
```

- It only sends about 15 lines before and after each suspected finding of Medium or higher, with secrets
  masked. If Gitleaks fails, AI does not run, because the masking may be incomplete.
- AI has no tools and cannot delete findings. What it calls a false positive stays in the report. AI cannot
  open the release gate.
- The audit stops calling AI at the token limit. A call that is already running still finishes, so the total
  can go slightly over.
- You pay for the API. The default model is `claude-opus-5-6`, which requires Anthropic to keep the data for
  30 days.

## 8. Using it in CI

An example for GitHub Actions. The CI machine is Linux and already has Docker:

```yaml
name: Audit
on:
  schedule: [{cron: "0 20 * * 0"}]
  workflow_dispatch:
permissions:
  contents: read
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with: {path: my-app, fetch-depth: 0, persist-credentials: false}
      - uses: actions/checkout@v7
        with: {repository: Mockletios/ai-software-auditor, path: auditor, persist-credentials: false}
      - uses: actions/setup-python@v7
        with: {python-version: "3.13"}
      - run: pip install -e auditor
      - run: auditor setup
      - run: auditor scan my-app
      - uses: actions/upload-artifact@v7
        if: always()
        with: {name: audit, path: audit-results}
```

The `scan` step fails the job when there are confirmed Critical findings. In a public repo, do not upload the
report as an artifact, because others can read it. Pin the auditor to a commit with `ref`.

## 9. Troubleshooting

| Message | What to do |
| --- | --- |
| `auditor` is not a command | Activate the environment again: `.venv\Scripts\activate`, or run `python -m auditor.cli` |
| Docker is not installed, Docker is not running | Open Docker Desktop and wait until `docker ps` works |
| The tool image is missing | Run `auditor setup` |
| The test images are missing | Run `auditor setup --live` |
| The source is too large, too many files | The limits are 2 GB and 100,000 files. Remove build output, or scan in parts |
| Stopped after 900 seconds | The project is too large for one tool. Scan its folders one by one |
| Dependencies have no pinned version | Add a lock file, such as `package-lock.json`, `uv.lock`, or a `requirements.txt` with `==` |
| This profile belongs to another project | `name` in `profile.toml` must match the name of the source folder |
| Could not build the image of the app | Read the error in the tool table. Usually a file is missing from `copy_files` |
| The app did not start | The report includes the end of the app's log. Usually the profile lacks an environment variable |

An interrupted test of a running app can leave containers behind. To remove them:

```
docker ps -aq --filter label=security-audit-live      # look first
docker rm -f -v <container id>
docker network ls --filter name=auditor-              # then docker network rm <name>
```

To uninstall: delete the repo folder, the images `security-audit-tools:local` and
`security-audit-live:local`, and the volume `security-audit-trivy`.
