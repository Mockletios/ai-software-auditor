# Writing a profile

**English** · [Tiếng Việt](../docs/vi/viet-ho-so.md)

A profile tells the auditor how to build a copy of your app and what must always be true. Put yours in
`profiles/<project>/`, Git ignores every folder here, or in a private repo and give its path to `--profile`.

- Use only fake keys, passwords and data.
- Do not keep the profile in the audited source, because anyone who can change the source could change the
  tests too.
- A profile runs the app's code, so only write one for a project that you trust.

## What your app needs

- An OpenAPI description that one command can print.
- Login with `Authorization: Bearer <token>`. Your own access control and rules decide how they call the app,
  but ZAP and Schemathesis only send a Bearer token.
- PostgreSQL, or no database. In that case you still have to declare `[database]`.
- It runs with read-only source. Only `/tmp` is writable.

## The files

| File | Purpose | Required |
| --- | --- | --- |
| `profile.toml` | How to build the copy, routes that are public on purpose, admin routes | Yes |
| `app.Dockerfile` | The environment of the app, installs only dependencies | Yes |
| `actors.py` | A `tokens()` function that returns the token of `user`, and of other accounts that your rules need | Yes |
| `rules.py` | Business rules that call the API | Recommended |
| `browser.py` | Workflows in a real browser | Recommended |
| `load.js`, `load_check.py` | The load test, and rules that run right after it | Recommended |
| `seed.py`, `stubs.py` | Create fake accounts, fake external services | Depends on the project |

When a "Recommended" file is missing, that group of tests is marked "Failed" and the release gate says "Needs
review before release".

## Step by step

Start with a copy of the [profile of the sample shop](../samples/live-shop/profile) and edit each file. The
example below is a FastAPI app in the folder `my-app`.

### 1. `app.Dockerfile`

Install only the dependencies. The source is mounted at `/src` at run time, not copied into the image.

```dockerfile
FROM python:3.13-slim-bookworm@sha256:...
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt
```

### 2. `profile.toml`

```toml
name = "my-app"                       # same as the name of the source folder

[app]
dockerfile = "app.Dockerfile"
copy_files = ["requirements.txt"]     # source files that the Dockerfile needs, paths are kept
command = ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
port = 8000
ready = "/health"                     # returns 200 when the app is ready
origin = "https://my-app.test"        # fake domain for the browser
prepare = [                           # run in this order before the app starts
  ["python", "scripts/migrate.py"],
  ["python", "/profile/seed.py"],
]
openapi = ["python", "-c", "import json, app.main as m; print(json.dumps(m.app.openapi()))"]

[app.env]                             # fake values
SESSION_SECRET = "audit-only"
TRUSTED_PROXY = "{runner_ip}"         # replaced with the address of the test machine

[database]
image = "postgres:16-alpine@sha256:..."   # the digest is required
url_env = "DATABASE_URL"                  # variable that receives the database address

[stubs]                               # leave this out if there are no external services
script = "stubs.py"
hosts = ["api.email.example"]

[access]
whoami = "/api/me"                    # 200 when signed in, anything else when not
admin = ["^/api/admin"]               # regular expressions
public = ["GET /health", "POST /api/login"]   # public on purpose, written as in OpenAPI

[load]
users = 20                            # at most 200
seconds = 40                          # at most 600
p95_ms = 1000
error_rate = 0.01

[scan]
minutes = 1                           # time for ZAP's test attacks, at most 60

[fuzz]
seconds = 60                          # at most 1800
exclude = ["/logout"]                 # routes that end the test session
```

Get the digest of an image with `docker buildx imagetools inspect python:3.13-slim-bookworm`.

### 3. `actors.py`

```python
from functools import cache

from audit_kit import client, need


@cache
def tokens():
    return {"user": sign_in("ann@example.com"), "other": sign_in("ben@example.com")}


def sign_in(email):
    body = {"email": email, "password": "Audit-Only-1"}  # account made by seed.py
    return need(client().post("/api/login", json=body)).json()["token"]
```

If the app has no accounts, return any string for `user`. The access control group will then be marked
"Failed".

### 4. `rules.py`

Each function is one thing that must be true:

```python
from actors import tokens
from audit_kit import client, expect, need, rule


@rule("Users cannot see each other's orders", severity="critical", cwe="CWE-639", group="security")
def orders_are_private():
    mine = need(client(token=tokens()["user"]).post("/api/orders", json={"item": 1})).json()
    status = client(token=tokens()["other"]).get(f"/api/orders/{mine['id']}").status_code
    expect(status in (403, 404), f"Another user got {status}")
```

| Function | Purpose |
| --- | --- |
| `@rule(name, severity=, cwe=, group=, fix=)` | Registers a rule. `severity` is `high` by default. `group` is `workflow` (default), `security`, `quality`, `performance` or `infrastructure` |
| `expect(condition, message)` | False means that the app breaks the rule |
| `need(response, *codes)` | A preparation step must succeed. If it fails, the rule was not checked, which is not a violation |
| `client(ip=, token=)` | A separate device, an `httpx.Client` that points to the app |
| `stub(host)` | Connects to a fake service, for example to read the emails that were sent |

Good rules to start with: each user's private data, underpaid orders or forged payment webhooks, webhooks that
arrive twice, limits on password guesses, old sessions that stop working after a password change.

After you write a rule, break the app on purpose once to make sure that the rule catches it.

### 5. `browser.py`

```python
from actors import tokens
from audit_browser import browser_page
from audit_kit import expect, rule


@rule("The home page has no errors", severity="medium")
def home_page_works():
    with browser_page() as page:  # a Playwright page
        page.goto("/")
        expect(not page.problems, "; ".join(page.problems))  # JavaScript errors and 5xx responses
```

### 6. `load.js` and `load_check.py`

`load.js` is a k6 script. Use the auditor's `options` so that the load limits hold, and call `saved()` after you
read back data that was just written. `load_check.py` is written like `rules.py`. It usually sends 10 identical
requests at once and counts how many succeed. See [`load.js`](../samples/live-shop/profile/load.js) and
[`load_check.py`](../samples/live-shop/profile/load_check.py) of the sample shop.

### 7. `stubs.py`, if the app calls external services

An HTTPS server on port 443 with the certificate `/work/stub.pem`. Every domain in `hosts` points to it. The
app trusts this certificate through `SSL_CERT_FILE` and `REQUESTS_CA_BUNDLE`.

```python
import json
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sent = []


class Handler(BaseHTTPRequestHandler):
    def reply(self, body):
        raw = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):  # a rule calls stub("api.email.example").get("/_audit/sent")
        self.reply(sent)

    def do_POST(self):  # the app sends an email
        sent.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
        self.reply({"id": len(sent)})


server = ThreadingHTTPServer(("0.0.0.0", 443), Handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain("/work/stub.pem")
server.socket = context.wrap_socket(server.socket, server_side=True)
server.serve_forever()
```

### 8. Run and adjust

```
auditor scan C:\dev\my-app --profile profiles/my-app
```

The first run usually reports many open routes. Decide for each one: add it to `public` if it is open on
purpose, or fix the app if it is not. From then on, a new route that is open by mistake is reported at once.
