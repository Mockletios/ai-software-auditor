"""Trang chủ của cửa hàng mẫu."""

from audit_browser import browser_page
from audit_kit import expect, rule


@rule("Trang chủ không có lỗi JavaScript", severity="medium")
def home_page_works():
    with browser_page() as page:
        page.goto("/")
        expect(not page.problems, "; ".join(page.problems))
