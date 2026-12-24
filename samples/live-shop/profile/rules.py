"""Quy tắc của cửa hàng mẫu."""

from actors import tokens
from audit_kit import client, expect, need, rule


@rule(
    "Khách không xem được đơn hàng của người khác",
    severity="critical", cwe="CWE-639", group="security", fix="So chủ đơn hàng.",
)  # fmt: skip
def orders_are_private():
    status = client(token=tokens()["other"]).get("/orders/1").status_code
    expect(status in (403, 404), f"Người khác xem đơn hàng nhận được {status}")


@rule("Khách xem được đơn hàng của mình")
def own_order_is_visible():
    order = need(client(token=tokens()["user"]).get("/orders/1")).json()
    expect(order["total"] == 100, f"Tổng tiền sai: {order}")
