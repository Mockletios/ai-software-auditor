"""Lowering findings: removes false alarms without hiding real bugs."""

import pytest

from auditor import merge
from auditor.constant_sql import ConstantSql
from auditor.models import Finding, Group, Severity
from auditor.triage import is_test, triage

IMPORTED = "TABLE = 'users'\n"


def is_constant(tmp_path, code: str) -> bool:
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg/names.py").write_text(IMPORTED)
    (tmp_path / "pkg/a.py").write_text(code)
    line = next(i for i, text in enumerate(code.splitlines(), 1) if "execute" in text)
    return ConstantSql(tmp_path).check("pkg/a.py", line, line)


@pytest.mark.parametrize(
    "code",
    [
        "T = 'x'\ndef f(cur, v):\n    cur.execute(f'SELECT {T} WHERE a=%s', (v,))",
        "from pkg.names import TABLE\ndef f(cur):\n    cur.execute(f'SELECT {TABLE}')",
        "from .names import TABLE as T\ndef f(cur):\n    cur.execute(f'SELECT {T}')",
        "def f(cur, v):\n    c = 'a' if v else 'b'\n    cur.execute(f'SELECT {c}')",
        "def f(cur, v):\n    w, p = [], []\n    if v:\n        w.append('a=%s'); p.append(v)\n"
        "    q = 'WHERE ' + ' AND '.join(w) if w else ''\n    cur.execute(f'SELECT {q}', p)",
        "def f(cur):\n    for t in ('a', 'b'):\n        cur.execute(f'DELETE FROM {t}')",
        "Q = {'a': 'x'}\ndef g(k):\n    return f'({Q[k]})'\n"
        "def f(cur, k):\n    cur.execute(f'SELECT {g(k)}')",
        "S = [('n', 'a'), ('m', 'b')]\ndef f(cur):\n    w = []\n    for n, c in S:\n"
        "        w.append(c)\n        cur.execute(' AND '.join(w))",
        "T = ['x']\ndef other(n):\n    T = []\n    T.append(n)\n    return n in T\n"
        "def f(cur):\n    cur.execute('SELECT ' + T[0])",
        "class A:\n    def f(self, cur):\n        w = 'a'\n        w += ' b'\n"
        "        cur.execute('SELECT ' + w)",
    ],
)
def test_constant_sql_is_recognised(tmp_path, code):
    assert is_constant(tmp_path, code)


@pytest.mark.parametrize(
    "code",
    [
        "def f(cur, v):\n    cur.execute(f'SELECT {v}')",
        "def f(cur, v):\n    cur.execute('SELECT %s' % v)",
        "def f(cur, v):\n    cur.execute('SELECT {}'.format(v))",
        "def f(cur, r):\n    q = r.args['q']\n    cur.execute(f'SELECT {q}')",
        "def f(cur, v):\n    w = ['a']\n    w.append(v)\n    cur.execute(' '.join(w))",
        "def f(cur, v):\n    w = ['a']\n    w[0] = v\n    cur.execute(' '.join(w))",
        "def f(cur, v):\n    w = ['a']\n    fill(w, v)\n    cur.execute(' '.join(w))",
        "def f(cur, v):\n    w = ['a']\n    x = w\n    x.append(v)\n    cur.execute(' '.join(w))",
        "def f(cur, v):\n    c = 'a'\n    c += v\n    cur.execute(f'SELECT {c}')",
        "def f(cur, v):\n    for t in v:\n        cur.execute(f'DELETE FROM {t}')",
        "def f(cur, v):\n    with v as t:\n        cur.execute(f'DELETE FROM {t}')",
        "def f(cur, v):\n    a, b = v\n    cur.execute(f'DELETE FROM {a}')",
        "def g(k):\n    return k\ndef f(cur, k):\n    cur.execute(f'SELECT {g(k)}')",
        "T = 'x'\ndef s(v):\n    global T\n    T = v\ndef f(cur):\n    cur.execute(f'SELECT {T}')",
        "T = 'x'\ndef o(cur, T):\n    def f():\n        cur.execute(f'SELECT {T}')\n    return f",
        "from unknown import T\ndef f(cur):\n    cur.execute(f'SELECT {T}')",
        "f = lambda cur, v: cur.execute(f'SELECT {v}')",
        "T = 'x'\ndef f(cur, v):\n    if (T := v):\n        cur.execute(f'SELECT {T}')",
        "T = 'x'\ndef f(cur, *T):\n    cur.execute(f'SELECT {T}')",
        "def f(cur, v):\n    try:\n        v()\n    except E as t:\n"
        "        cur.execute(f'SELECT {t}')",
        "t = 'x'\ndef f(cur, v):\n    try:\n        v()\n    except E as t:\n"
        "        cur.execute(f'SELECT {t}')",
        "t = 'x'\ndef f(cur, v):\n    from unknown import t\n    cur.execute(f'SELECT {t}')",
        "t = 'x'\ndef f(cur, v):\n    match v:\n        case t:\n"
        "            cur.execute(f'SELECT {t}')",
        "t = 'x'\ndef f(cur, v):\n    [cur.execute(f'SELECT {t}') for t in v]",
        "T = ['x']\ndef add(v):\n    T.append(v)\ndef f(cur):\n    cur.execute('SELECT ' + T[0])",
        "T = {'x': 'a'}\ndef add(v):\n    T['x'] = v\ndef f(cur):\n"
        "    cur.execute('SELECT ' + T['x'])",
        "T = ['x']\ndef add(v):\n    fill(T, v)\ndef f(cur):\n    cur.execute('SELECT ' + T[0])",
        "def f(cur, v):\n    w = ['a']\n    def g():\n        w.append(v)\n    g()\n"
        "    cur.execute(' '.join(w))",
    ],
)
def test_outside_data_is_never_called_constant(tmp_path, code):
    assert not is_constant(tmp_path, code)


def finding(path, **changes) -> Finding:
    values = {
        "tools": ["Semgrep"], "rule": "sql", "title": "t", "message": "m", "line": 2,
        "end_line": 4, "severity": Severity.HIGH, "group": Group.SECURITY, "cwe": ["CWE-89"],
    }  # fmt: skip
    return Finding(path=path, **values | changes)


def test_triage_lowers_but_keeps_findings(tmp_path):
    (tmp_path / "a.py").write_text("def f(cur, v):\n    cur.execute(f'SELECT {v}')\n")
    (tmp_path / "b.py").write_text("def f(cur, v):\n    cur.execute('SELECT ' + 'b')\n")
    items = [
        finding("a.py"),
        finding("b.py"),
        finding("tests/test_a.py"),
        finding("tests/a.py", rule="secret/generic-api-key", cwe=[]),
        finding("tests/a.py", rule="secret/aws-access-token", cwe=[]),
    ]
    triage(items, tmp_path)
    assert [item.severity.value for item in items] == ["high", "low", "low", "medium", "high"]
    assert "Lowered from High" in items[1].message and "Lowered" not in items[0].message


def test_sql_built_outside_a_call(tmp_path):
    (tmp_path / "a.py").write_text("A = 'x'\nB = f'SELECT {A}'\nC = f'SELECT {input()}'\n")
    check = ConstantSql(tmp_path).check
    assert check("a.py", 2, 2) and not check("a.py", 3, 3) and not check("a.py", 1, 1)


def test_recognises_test_code():
    assert is_test("tests/a.py") and is_test("web/a.test.mjs") and is_test("a/test_b.py")
    assert not is_test("app/latest.py") and not is_test("app/contest/views.py")


def test_merges_the_same_sql_reported_inside_a_longer_statement():
    items = [
        finding("a.py"),
        finding("a.py", tools=["Ruff"], rule="ruff/S608", line=3, severity=Severity.MEDIUM),
        finding("a.py", tools=["Ruff"], rule="ruff/S608", line=9, severity=Severity.MEDIUM),
    ]
    assert [(f.line, f.tools) for f in merge.merge(items)] == [
        (2, ["Ruff", "Semgrep"]),
        (9, ["Ruff"]),
    ]
