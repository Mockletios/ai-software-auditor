"""Rules of the sample shop."""

from actors import tokens
from audit_kit import client, expect, need, rule


@rule(
    "Customers cannot see each other's orders",
    severity="critical", cwe="CWE-639", group="security", fix="Check who owns the order.",
)  # fmt: skip
def orders_are_private():
    status = client(token=tokens()["other"]).get("/orders/1").status_code
    expect(status in (403, 404), f"Another customer asked for the order and got {status}")


@rule("Customers can see their own orders")
def own_order_is_visible():
    order = need(client(token=tokens()["user"]).get("/orders/1")).json()
    expect(order["total"] == 100, f"Wrong total: {order}")
