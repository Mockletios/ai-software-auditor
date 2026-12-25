# How it works

**English** · [Tiếng Việt](vi/quy-trinh.md)

```
source ─> 1 clean copy ─> 2 detect ─> 3 scan in a sandbox ─> 4 merge ─> 5 lower severity
                                                                                │
report <─ 10 score <─ 9 AI (if on) <─ 8 reviewed list <─ 7 server <─ 6 run the app (with a profile)
```

The code of this flow is in [`pipeline.py`](../src/auditor/pipeline.py).

| Step | What happens | File |
| --- | --- | --- |
| 1 | Copies the source to a temporary folder. Does not follow symlinks, blocks paths that escape and ZIP bombs. Leaves out `node_modules`, `venv` and the like. Drops files and comments that the project uses to silence findings | `workspace.py` |
| 2 | Reads file names and manifests to find languages, frameworks, lock files, Dockerfiles, nginx and systemd files. Reads the branch, the commit and how many commits of the main branch are missing | `detect.py`, `git_state.py` |
| 3 | Runs each tool in its own container, two at a time. A tool that does not apply to the project is marked "Not applicable" | `sandbox.py`, `adapters/`, `systemd.py` |
| 4 | Merges findings when two tools report the same problem in the same place | `merge.py` |
| 5 | Lowers less dangerous findings based on their context, and records why | `triage.py`, `constant_sql.py` |
| 6 | Builds a copy of the app, runs seven groups of tests, deletes the copy | `live/` |
| 7 | Reads the output of the server script | `server_report.py` |
| 8 | Masks secrets, gives each finding an id, compares with the reviewed list | `redact.py`, `merge.py`, `reviews.py` |
| 9 | Sends code with masked secrets to Claude for review | `ai.py` |
| 10 | Lists what was checked, scores, decides the release gate, writes HTML, JSON and SARIF | `scoring.py`, `report.py`, `sarif.py` |

## The sandbox for reading source

The audited source is untrusted data. Each tool runs in a container:

- without network, and without access to files or environment variables of your machine;
- with read-only source and file system, only `/tmp` in RAM is writable;
- as an unprivileged user without any Linux capabilities;
- with at most 4 GB RAM, 2 CPUs, 512 processes, 15 minutes and 200 MB of output.

The project's code does not run. Its configuration is not loaded either, because an ESLint configuration
file, for example, is code. If Docker has [gVisor](https://gvisor.dev/docs) (`runsc`), the auditor uses it for
stronger isolation.

Only these steps use the network: `auditor setup` and `auditor update`, downloading the repo when you give a
GitHub address, building the image of the app when there is a profile, and calling the Claude API with
`--ai`.

## The copy of the running app

```
┌──────── private Docker network, no Internet, no ports open on your machine ────────┐
│  test machine ──> app ──> empty PostgreSQL                                         │
│                    └────> fake external services (email, payment...)               │
└────────────────────────────────────────────────────────────────────────────────────┘
```

1. Builds an image from the profile's Dockerfile. This step has network, but only receives the files listed in
   `copy_files`.
2. Creates a private network, starts an empty database with a random password, and starts the fake services
   with a certificate made for this run.
3. Runs the `prepare` commands, for example to create tables and fake accounts.
4. Starts the app with read-only source, waits for the `ready` route, and gets the OpenAPI description.
5. Runs in turn: access control, business rules, browser, load, data after the load, ZAP, Schemathesis.
   Schemathesis is last because it leaves junk in the database.
6. Deletes the containers, network, image and temporary folder, also after an error.

## Principles

- **Never say "checked" without being sure.** A failed tool, unreadable output, a dependency without a known
  version or a broken test login all mark that row "No".
- **Never delete findings.** They are only lowered, with a reason. The reviewed list and AI cannot delete
  anything either.
- **The audited project cannot praise itself.** Its files and comments that silence findings are ignored.
  Profiles and reviewed lists come from the person who runs the audit, never from the source.
- **AI does not decide.** A person must still look at Critical and High findings, even if AI calls them false
  positives.
- **Secrets stay inside.** The values of keys are masked before they reach the report or AI.
