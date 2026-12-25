"""The reviewed list only tidies the report. It never hides new, serious or changed findings."""

import pytest
from test_core import finding, result

from auditor import cli, pipeline, report, reviews, scoring
from auditor.models import Gate, ReviewState, Severity
from auditor.sarif import to_sarif

TITLE = "Finding to watch"


def scanned(tmp_path, code="x = 1\n", **changes):
    (tmp_path / "app.py").write_bytes(code.encode())
    item = finding(**{"severity": Severity.MEDIUM, "title": TITLE, "fingerprint": "f1"} | changes)
    reviews.add_file_hashes([item], tmp_path)
    return item


def reviewed(item, *, confirmed=False):
    entries = reviews.ReviewList(project="demo")
    reviews.add(entries, result([item]), [item.fingerprint], reason="The reason", by="Claude")
    if confirmed:
        assert reviews.confirm(entries, [], by="An") == 1
    return entries


def main_list(html):
    return html.split("Findings to handle</h2>")[1].split("<h2>")[0]


def test_pending_and_confirmed_go_to_their_own_sections(tmp_path):
    item = scanned(tmp_path)
    reviews.apply([item], reviewed(item))
    html = report.render(result([item]))
    assert item.review.state is ReviewState.PENDING
    assert "waiting for a person to confirm (1)" in html and TITLE not in main_list(html)

    reviews.apply([item], reviewed(item, confirmed=True))
    html = report.render(result([item]))
    assert "Reviewed and confirmed (1)" in html and "confirmed by An" in html
    assert TITLE in html and TITLE not in main_list(html)


def test_changed_file_brings_the_finding_back(tmp_path):
    entries = reviewed(scanned(tmp_path), confirmed=True)
    changed = scanned(tmp_path, code="x = input()\n")
    reviews.apply([changed], entries)
    assert changed.review.state is ReviewState.OUTDATED
    page = main_list(report.render(result([changed])))
    assert TITLE in page and "review it again" in page and "The reason" in page
    assert "suppressions" not in to_sarif(result([changed]))["runs"][0]["results"][0]


def test_windows_line_endings_are_the_same_file(tmp_path):
    entries = reviewed(scanned(tmp_path, code="a = 1\nb = 2\n"))
    item = scanned(tmp_path, code="a = 1\r\nb = 2\r\n")
    reviews.apply([item], entries)
    assert item.review.state is ReviewState.PENDING


@pytest.mark.parametrize("severity", [Severity.HIGH, Severity.CRITICAL])
def test_serious_findings_stay_in_the_main_list(tmp_path, severity):
    item = scanned(tmp_path, severity=severity)
    reviews.apply([item], reviewed(item, confirmed=True))
    assert TITLE in main_list(report.render(result([item])))
    assert "suppressions" not in to_sarif(result([item]))["runs"][0]["results"][0]
    assert scoring.gate([item], [])[0] is Gate.NEEDS_REVIEW


def test_score_ignores_the_list(tmp_path):
    item = scanned(tmp_path)
    before = result([item]).scores
    reviews.apply([item], reviewed(item, confirmed=True))
    assert result([item]).scores == before


def test_other_findings_are_not_covered(tmp_path):
    entries = reviewed(scanned(tmp_path), confirmed=True)
    others = [scanned(tmp_path, fingerprint="f2"), scanned(tmp_path, rule="khac")]
    reviews.apply(others, entries)
    assert [item.review for item in others] == [None, None]


def test_new_review_of_a_confirmed_item_waits_again(tmp_path):
    item = scanned(tmp_path)
    entries = reviewed(item, confirmed=True)
    reviews.add(entries, result([item]), ["f1"], reason="Other", by="Claude")
    assert len(entries.items) == 1 and not entries.items[0].confirmed_by


def test_sarif_marks_only_confirmed_as_accepted(tmp_path):
    item = scanned(tmp_path)
    for confirmed, status in ((False, "underReview"), (True, "accepted")):
        reviews.apply([item], reviewed(item, confirmed=confirmed))
        entry = to_sarif(result([item]))["runs"][0]["results"][0]
        assert entry["suppressions"][0]["status"] == status


def test_findings_without_a_file_cannot_be_reviewed(tmp_path):
    item = scanned(tmp_path, path="../ngoai.py")
    assert item.file_hash == ""
    with pytest.raises(reviews.ReviewError):
        reviewed(item)


def test_commands(tmp_path, capsys):
    item = scanned(tmp_path)
    source, target = tmp_path / "findings.json", tmp_path / "reviewed" / "demo.json"
    source.write_text(result([item]).model_dump_json(), encoding="utf-8")
    assert cli.main(["review", str(source), str(target), "f1", "--reason", "Why", "--by", "A"]) == 0
    assert not reviews.load(target).items[0].confirmed_by
    assert cli.main(["confirm", str(target), "f1", "--by", "B"]) == 0
    assert reviews.load(target).items[0].confirmed_by == "B"
    assert cli.main(["confirm", str(target), "sai", "--by", "B"]) == 2
    target.write_text("{", encoding="utf-8")
    assert cli.main(["scan", str(tmp_path), "--reviewed", str(target)]) == 2
    assert "Cannot read the reviewed list" in capsys.readouterr().err


def test_list_of_another_project_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(pipeline.Sandbox, "check_ready", staticmethod(lambda: None))
    (tmp_path / "app.py").write_text("x = 1\n")
    with pytest.raises(reviews.ReviewError, match="khac"):
        pipeline.audit(str(tmp_path), reviewed=reviews.ReviewList(project="khac"))
