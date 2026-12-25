"""English is the source language, and every text that people see has a Vietnamese translation."""

import ast
import re
import subprocess
from pathlib import Path
from string import Formatter

import pytest
from test_core import finding, result

from auditor import cli, i18n, merge, report, server_report

ROOT = Path(__file__).parents[1]
VIETNAMESE = re.compile("[\u0102\u0103\u0110\u0111\u01a0\u01a1\u01af\u01b0\u1ea0-\u1ef9]")
LINK = "Ti\u1ebfng Vi\u1ec7t"  # English docs link to their Vietnamese version by this name.
TRANSLATED = re.compile(r"(^README\.vi\.md|^docs/vi/.+|/locales/vi\.json)$")


@pytest.fixture
def vietnamese():
    i18n.use("vi")
    yield
    i18n.use("en")


def texts() -> set[str]:
    found = set()
    for path in (ROOT / "src/auditor").rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text("utf-8"))):
            if isinstance(node, ast.Call) and getattr(node.func, "id", "") in ("t", "mark"):
                if isinstance(node.args[0], ast.Constant):
                    found.add(node.args[0].value)
    page = (ROOT / "src/auditor/templates/report.html").read_text("utf-8")
    return found | set(re.findall(r'\bt\("([^"]+)"', page))


def test_catalog_matches_the_source():
    assert set(i18n.catalog("vi")) == texts()


def test_placeholders_match():
    def fields(text):
        return sorted(name for _, name, _, _ in Formatter().parse(text) if name)

    for english, translated in i18n.catalog("vi").items():
        assert fields(english) == fields(translated)


def test_only_translations_are_in_vietnamese():
    listed = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True)
    paths = [name for name in listed.stdout.splitlines() if (ROOT / name).is_file()]
    if not paths:
        pytest.skip("not a Git clone")
    found = [
        name
        for name in paths
        if not TRANSLATED.search(name)
        and VIETNAMESE.search((ROOT / name).read_text("utf-8").replace(LINK, ""))
    ]
    assert found == []


def test_vietnamese_report(vietnamese):
    html = report.render(result([finding()]))
    assert '<html lang="vi">' in html
    assert "Ph\u1ea1m vi ki\u1ec3m tra" in html and "What was checked" not in html


def test_server_texts_are_translated(vietnamese):
    text = "PostgreSQL (port 5432) listens on a public address, only the firewall blocks it"
    shown = server_report.show(text)
    assert "(c\u1ed5ng 5432)" in shown and "ch\u1ec9 c\u00f2n t\u01b0\u1eddng l\u1eeda" in shown
    assert server_report.show("Something new") == "Something new"


def test_server_warnings_are_known():
    script = (ROOT / "scripts/server_check.sh").read_text("utf-8")
    used = re.findall(r'(?:warn|fail) "([^$][^"]+)"', script) + re.findall(
        r'section "\d+\. ([^"]+)"', script
    )
    known = {re.split(r" ?\{", text)[0] for text in server_report.SCRIPT_TEXTS}
    assert {re.split(r" ?\$", text)[0] for text in used} <= known


def test_unknown_language_is_refused(monkeypatch, capsys):
    monkeypatch.setenv("AUDITOR_LANG", "xx")
    assert cli.main(["update"]) == 2
    assert "Unknown language 'xx'" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        cli.main(["update", "--lang", "xx"])


def test_ids_match_reviewed_lists_of_version_0_7_0():
    item = finding(evidence="  3 | key = [REDACTED]")
    merge.add_fingerprints([item])
    assert item.fingerprint == "4f7bd3da8c799128"
