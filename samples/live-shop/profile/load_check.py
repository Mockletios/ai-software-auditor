"""Many simultaneous requests to the sample shop."""

from concurrent.futures import ThreadPoolExecutor

from actors import tokens
from audit_kit import client, expect, rule


@rule("A discount code works only once", cwe="CWE-362", fix="Lock before checking.")
def coupon_works_once():
    http = client(token=tokens()["user"])
    with ThreadPoolExecutor(10) as pool:
        codes = list(pool.map(lambda _: http.post("/redeem").status_code, range(10)))
    expect(codes.count(200) == 1, f"It worked {codes.count(200)} times")
