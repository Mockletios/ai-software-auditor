"""Every module needs a README and a changelog, and changes must be recorded."""

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
spec = importlib.util.spec_from_file_location("changelog", ROOT / "scripts/check_changelog.py")
changelog = importlib.util.module_from_spec(spec)
spec.loader.exec_module(changelog)


@pytest.mark.parametrize("folder", changelog.OWNERS)
def test_every_module_has_a_changelog(folder):
    assert changelog.entries((ROOT / folder / "README.md").read_text("utf-8"))


def test_a_change_needs_a_new_line_in_its_own_readme():
    old = f"{changelog.HEADING}\n\n- 2026-01-01 · a\n"
    new = old + "- 2026-01-02 · b\n"
    code = {"src/auditor/adapters/x.py": ("", "")}
    readme = "src/auditor/adapters/README.md"
    assert changelog.problems(code | {readme: (old, new)}) == []
    assert changelog.problems(code | {readme: (old, old + "new words")})
    assert changelog.problems(code | {"src/auditor/README.md": (old, new)})
    assert changelog.problems({"CLAUDE.md": ("", "")}) == []
