"""Trình duyệt thật cho file browser.py trong hồ sơ. Chạy trong container kiểm thử.

Ứng dụng được mở qua HTTPS ở đúng tên miền của hồ sơ, để cookie Secure và CSP hoạt động như thật.
Bản sao không ra được Internet nên lời gọi tới trang ngoài bị chặn và không tính là lỗi.
"""

from __future__ import annotations

import http.client
import os
import ssl
import subprocess
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from audit_kit import BASE_URL
from playwright.sync_api import sync_playwright

ORIGIN = os.environ["AUDIT_ORIGIN"]
HOST = urlsplit(ORIGIN).hostname
CERT, KEY = "/tmp/cert.pem", "/tmp/key.pem"  # noqa: S108
SKIP = {"connection", "transfer-encoding", "content-length", "keep-alive", "server", "date"}


class _Proxy(BaseHTTPRequestHandler):
    """Đóng vai nginx: nhận HTTPS rồi chuyển vào ứng dụng."""

    protocol_version = "HTTP/1.1"

    def forward(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        headers = {k: v for k, v in self.headers.items() if k.lower() != "connection"}
        headers |= {"X-Forwarded-Proto": "https", "X-Forwarded-For": "10.30.0.1"}
        app = http.client.HTTPConnection(urlsplit(BASE_URL).netloc, timeout=30)
        app.request(self.command, self.path, body or None, headers)
        answer = app.getresponse()
        content = answer.read()
        self.send_response(answer.status)
        for name, value in answer.getheaders():
            if name.lower() == "location":
                value = value.replace(f"http://{HOST}/", f"{ORIGIN}/")
            if name.lower() not in SKIP:
                self.send_header(name, value)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(content)
        app.close()

    do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = forward

    def log_message(self, *_args):
        pass


def start_https(port=8443):
    names = ["-subj", f"/CN={HOST}", "-addext", f"subjectAltName=DNS:{HOST}"]
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", *names,
         "-keyout", KEY, "-out", CERT],
        check=True, capture_output=True,
    )  # fmt: skip
    server = ThreadingHTTPServer(("127.0.0.1", port), _Proxy)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(CERT, KEY)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return port


_port = None


@contextmanager
def browser_page(**options):
    """Mở một trang. `page.problems` ghi lỗi JavaScript và lỗi 5xx xảy ra trong lúc dùng."""
    global _port
    _port = _port or start_https()
    with sync_playwright() as playwright:
        # Container đã khóa quyền nên Chromium không dựng được sandbox riêng của nó.
        browser = playwright.chromium.launch(
            chromium_sandbox=False, args=[f"--host-resolver-rules=MAP {HOST}:443 127.0.0.1:{_port}"]
        )
        context = browser.new_context(base_url=ORIGIN, ignore_https_errors=True, **options)
        context.route(
            lambda url: urlsplit(url).hostname != HOST and url.startswith("http"),
            lambda route: route.abort(),
        )
        page = context.new_page()
        page.set_default_timeout(15000)
        page.problems = []
        page.on("pageerror", lambda error: page.problems.append(f"Lỗi JavaScript: {error}"))

        def note_failure(answer):
            if answer.status >= 500:
                route = f"{answer.request.method} {urlsplit(answer.url).path}"
                page.problems.append(f"{route} trả về {answer.status}")

        page.on("response", note_failure)
        try:
            yield page
        finally:
            browser.close()
