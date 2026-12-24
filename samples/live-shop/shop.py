"""Cửa hàng mẫu có lỗi cài sẵn. FIXED=1 tắt hết lỗi. Không triển khai."""

import html
import itertools
import json
import os
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote_plus

FIXED = os.environ.get("FIXED") == "1"
USERS = {"token-an": "an", "token-binh": "binh"}
ORDERS = {1: {"owner": "an", "total": 100}, 2: {"owner": "binh", "total": 200}}
CARTS, COUPONS, lock, writes = {}, {}, threading.Lock(), itertools.count(1)
SAFE_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; base-uri 'self'; "
    "frame-ancestors 'none'; form-action 'self'",
    "X-Content-Type-Options": "nosniff",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
}
PAGE = "<!doctype html><title>Shop</title><h1>Shop</h1>%s"


def openapi():
    number = {"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}
    search = {"name": "q", "in": "query", "required": True, "schema": {"type": "string"}}
    amount = {"name": "amount", "in": "query", "required": True, "schema": {"type": "string"}}
    paths = {
        "/health": {}, "/me": {}, "/admin/users": {}, "/reports": {},
        "/orders/{id}": {"parameters": [number]}, "/tax": {"parameters": [amount]},
        "/search": {"parameters": [search]}, "/cart": {},
    }  # fmt: skip
    answers = {"responses": {"200": {"description": "ok"}}}
    return {
        "openapi": "3.1.0",
        "info": {"title": "Shop", "version": "1"},
        "paths": {path: {"get": extra | answers} for path, extra in paths.items()}
        | {"/redeem": {"post": answers}, "/cart/{id}": {"put": {"parameters": [number]} | answers}},
    }


def answer(path, query, user):
    if path == "/health":
        return 200, {"ok": True}
    # LỖI: báo cáo không cần đăng nhập.
    if path == "/reports" and not FIXED:
        return 200, {"revenue": 300}
    if not user:
        return 401, {}
    if path == "/me":
        return 200, {"user": user}
    if path == "/reports":
        return 200, {"revenue": 300}
    if path == "/admin/users":
        # LỖI: không kiểm tra quyền admin.
        return (403, {}) if FIXED else (200, list(USERS.values()))
    if match := re.fullmatch(r"/orders/(\d{1,9})", path):
        order = ORDERS.get(int(match[1]))
        # LỖI: không so chủ đơn hàng.
        if not order or (FIXED and order["owner"] != user):
            return 404, {}
        return 200, order
    if path == "/cart":
        return 200, {"item": CARTS.get(user)}
    if path == "/tax":
        amount = query.removeprefix("amount=")
        if FIXED and not re.fullmatch(r"[0-9]{1,9}", amount):
            return 422, {}
        # LỖI: không kiểm tra dữ liệu vào.
        return 200, {"tax": int(amount) // 10}
    return 404, {}


def change(method, path, user):
    if not user:
        return 401, {}
    if method == "PUT" and (match := re.fullmatch(r"/cart/(\d{1,9})", path)):
        # LỖI: cứ 10 lần ghi thì mất một lần mà vẫn báo thành công.
        if FIXED or next(writes) % 10:
            CARTS[user] = int(match[1])
        return 200, {}
    if method == "POST" and path == "/redeem":
        if FIXED:
            with lock:
                return redeem(user)
        return redeem(user)
    return 404, {}


def redeem(user):
    """LỖI khi không có khóa: hai yêu cầu cùng lúc đều dùng được một mã."""
    if COUPONS.get(user):
        return 409, {}
    time.sleep(0.05)
    COUPONS[user] = True
    return 200, {}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path == "/":
            # LỖI: gọi hàm không tồn tại.
            return self.reply(
                200, PAGE % ("" if FIXED else "<script>start()</script>"), "text/html"
            )
        if path == "/search":
            text = unquote_plus(query.removeprefix("q="))
            # LỖI: đưa thẳng chữ người dùng gõ vào trang.
            return self.reply(200, PAGE % (html.escape(text) if FIXED else text), "text/html")
        user = self.user()
        try:
            status, body = answer(path, query, user)
        except ValueError:
            import traceback

            traceback.print_exc()
            status, body = 500, {}
        return self.reply(status, json.dumps(body), "application/json")

    def version_string(self):
        return "shop" if FIXED else super().version_string()

    def do_change(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        status, body = change(self.command, self.path.partition("?")[0], self.user())
        return self.reply(status, json.dumps(body), "application/json")

    do_POST = do_PUT = do_change

    def user(self):
        token = self.headers.get("Authorization", "").removeprefix("Bearer ")
        # Mỗi người dùng của bài thử tải có tài khoản riêng: token-tai1, token-tai2...
        return USERS.get(token) or (token if re.fullmatch(r"token-tai\d+", token) else None)

    def reply(self, status, text, kind):
        raw = text.encode("utf-8", "replace")
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(raw)))
        for name, value in SAFE_HEADERS.items() if FIXED else ():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *_args):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("", 8000), Handler).serve_forever()
