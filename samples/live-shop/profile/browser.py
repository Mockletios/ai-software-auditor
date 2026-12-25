"""Home page of the sample shop."""

from audit_browser import browser_page
from audit_kit import expect, rule


@rule("The home page has no JavaScript errors", severity="medium")
def home_page_works():
    with browser_page() as page:
        page.goto("/")
        expect(not page.problems, "; ".join(page.problems))
