"""Nhiều yêu cầu cùng lúc vào cửa hàng mẫu."""

from concurrent.futures import ThreadPoolExecutor

from actors import tokens
from audit_kit import client, expect, rule


@rule("Mã giảm giá chỉ dùng được một lần", cwe="CWE-362", fix="Khóa trước khi kiểm tra.")
def coupon_works_once():
    http = client(token=tokens()["user"])
    with ThreadPoolExecutor(10) as pool:
        codes = list(pool.map(lambda _: http.post("/redeem").status_code, range(10)))
    expect(codes.count(200) == 1, f"Dùng được {codes.count(200)} lần")
