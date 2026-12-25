"""Language of reports and messages.

The source text is English. Each other language is one file in `locales/` that maps the English text
to its translation. A text without a translation is shown in English.
"""

from __future__ import annotations

import json
from importlib.resources import files

DEFAULT = "en"
LANGUAGES = (DEFAULT, "vi")
language = DEFAULT
_catalog: dict[str, str] = {}


class LanguageError(ValueError):
    pass


def use(name: str) -> None:
    global language, _catalog
    if name not in LANGUAGES:
        raise LanguageError(f"Unknown language {name!r}, choose one of: {', '.join(LANGUAGES)}")
    language = name
    _catalog = {} if name == DEFAULT else catalog(name)


def catalog(name: str) -> dict[str, str]:
    return json.loads((files("auditor") / "locales" / f"{name}.json").read_text("utf-8"))


def t(text: str, /, **values: object) -> str:
    """Translate `text`, then fill in its `{placeholders}`."""
    translated = _catalog.get(text, text)
    return translated.format(**values) if values else translated


def mark(text: str) -> str:
    """Mark a constant that is translated later, when it is shown."""
    return text
