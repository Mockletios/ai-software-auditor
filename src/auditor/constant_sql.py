"""Checks whether SQL built from strings in Python uses only constants from the code.

Scanners report SQL injection for every SQL string that is put together, even when the parts are
constants and user data goes through `%s` parameters. This module only reads the syntax tree and
runs nothing. When it is not certain it answers "no", so the finding keeps its severity.
"""

from __future__ import annotations

import ast
from pathlib import Path

EXECUTE = {"execute", "executemany"}
# Methods that only return data taken from the object they are called on.
KEEPS_CONSTANT = {"strip", "lower", "upper", "items", "keys", "values"}
MUTATORS = {"append", "extend", "insert"}
MAX_DEPTH = 40
Function = ast.FunctionDef | ast.AsyncFunctionDef
Scope = ast.Module | ast.FunctionDef | ast.AsyncFunctionDef


class _Module:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.tree = ast.parse(path.read_text(encoding="utf-8"))
        self.parents = {
            child: node for node in ast.walk(self.tree) for child in ast.iter_child_nodes(node)
        }

    def scope_of(self, node: ast.AST) -> Scope:
        """The function or module that contains the node."""
        while node in self.parents:
            node = self.parents[node]
            if isinstance(node, Scope | ast.Lambda | ast.ClassDef):
                break
        return node

    def nodes_in(self, scope: Scope) -> list[ast.AST]:
        return [node for node in ast.walk(scope) if self.scope_of(node) is scope]


class ConstantSql:
    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        self.modules: dict[Path, _Module | None] = {}

    def check(self, path: str, line: int, end_line: int) -> bool:
        """True when every SQL statement on these lines is built only from constants."""
        module = self._load(self.root / path)
        if module is None:
            return False
        nearby = [
            node
            for node in ast.walk(module.tree)
            if isinstance(node, ast.expr)
            and node.lineno <= max(line, end_line)
            and (node.end_lineno or node.lineno) >= line
        ]
        calls = [
            node
            for node in nearby
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in EXECUTE
        ]
        if any(not call.args for call in calls):
            return False
        # Without an execute call here, check the string expression that the tool pointed at.
        queries = [call.args[0] for call in calls] or [
            node
            for node in nearby
            if node.lineno == line and isinstance(node, ast.JoinedStr | ast.BinOp)
        ]
        try:
            return bool(queries) and all(
                self._constant(query, module, frozenset()) for query in queries
            )
        except RecursionError:
            return False

    def _load(self, path: Path) -> _Module | None:
        path = path.resolve()
        if path not in self.modules:
            module = None
            if path.suffix == ".py" and path.is_relative_to(self.root) and path.is_file():
                try:
                    module = _Module(path)
                except (SyntaxError, ValueError, RecursionError, MemoryError):
                    module = None
            self.modules[path] = module
        return self.modules[path]

    def _constant(self, node: ast.AST | None, module: _Module, seen: frozenset) -> bool:
        def check(*nodes: ast.AST | None) -> bool:
            return all(self._constant(item, module, seen) for item in nodes)

        match node:
            case ast.Constant():
                return True
            case ast.JoinedStr(values=values):
                return check(*values)
            case ast.FormattedValue(value=value, format_spec=spec):
                return check(value) and (spec is None or check(spec))
            case ast.BinOp(left=left, op=ast.Add() | ast.Mod(), right=right):
                return check(left, right)
            case ast.IfExp(body=body, orelse=orelse):
                return check(body, orelse)
            case ast.BoolOp(values=values):
                return check(*values)
            case ast.List(elts=items) | ast.Tuple(elts=items) | ast.Set(elts=items):
                return check(*items)
            case ast.Dict(keys=keys, values=values):
                return check(*keys, *values)
            case ast.Subscript(value=value):
                # An element picked from a set of constants is still a constant.
                return check(value)
            case ast.Call():
                return self._call(node, module, seen)
            case ast.Name():
                return self._name(node, module, seen)
        return False

    def _call(self, node: ast.Call, module: _Module, seen: frozenset) -> bool:
        values = [*node.args, *(keyword.value for keyword in node.keywords)]
        match node.func:
            case ast.Attribute(value=owner, attr="join" | "format"):
                return all(self._constant(item, module, seen) for item in (owner, *values))
            case ast.Attribute(value=owner, attr=name) if name in KEEPS_CONSTANT and not values:
                return self._constant(owner, module, seen)
            case ast.Name(id=name):
                functions = [
                    item
                    for item in module.nodes_in(module.tree)
                    if isinstance(item, Function) and item.name == name
                ]
                if len(functions) != 1 or functions[0].decorator_list or functions[0] in seen:
                    return False
                inside = module.nodes_in(functions[0])
                returns = [item for item in inside if isinstance(item, ast.Return)]
                generator = any(isinstance(item, ast.Yield | ast.YieldFrom) for item in inside)
                deeper = seen | {functions[0]}
                return (
                    bool(returns)
                    and not generator
                    and all(self._constant(item.value, module, deeper) for item in returns)
                )
        return False

    def _name(self, node: ast.Name, module: _Module, seen: frozenset) -> bool:
        scope = module.scope_of(node)
        if isinstance(scope, Function) and self._binds(module, scope, node.id):
            return self._variable(node.id, scope, module, seen)
        if isinstance(scope, Function) and module.scope_of(scope) is not module.tree:
            # Function nested in a function or class: accepted if the outer one has no such name.
            outer = module.scope_of(scope)
            while outer is not module.tree:
                if not isinstance(outer, ast.ClassDef) and (
                    isinstance(outer, ast.Lambda) or self._binds(module, outer, node.id)
                ):
                    return False
                outer = module.scope_of(outer)
        elif not isinstance(scope, Scope):
            return False
        return self._variable(node.id, module.tree, module, seen)

    @staticmethod
    def _binds(module: _Module, scope: Function, name: str) -> bool:
        arguments = {item.arg for item in ast.walk(scope.args) if isinstance(item, ast.arg)}
        return name in arguments or any(
            (isinstance(item, ast.Name) and item.id == name and not isinstance(item.ctx, ast.Load))
            or (isinstance(item, ast.alias) and name in (item.asname or item.name, "*"))
            or _names_otherwise(item, name)
            for item in ast.walk(scope)
        )

    def _variable(self, name: str, scope: Scope, module: _Module, seen: frozenset) -> bool:
        """Every assignment and change of the variable must use constants."""
        key = (module.path, scope, name)
        if key in seen:
            return True  # The variable refers to itself: its other assignments are checked already.
        if len(seen) > MAX_DEPTH:
            return False
        seen = seen | {key}
        if any(
            isinstance(item, ast.Global | ast.Nonlocal) and name in item.names
            for item in ast.walk(module.tree)
        ):
            return False
        if isinstance(scope, Function) and name in {
            item.arg for item in ast.walk(scope.args) if isinstance(item, ast.arg)
        }:
            return False
        nodes = module.nodes_in(scope)
        found = False
        for item in nodes:
            if _names_otherwise(item, name) or isinstance(item, ast.Import):
                names = [a.asname or a.name for a in getattr(item, "names", [])]
                if not isinstance(item, ast.Import) or name in names:
                    return False
            if isinstance(item, ast.ImportFrom):
                if any(alias.name == "*" for alias in item.names):
                    return False
                for alias in item.names:
                    if (alias.asname or alias.name) == name:
                        found = True
                        if not self._imported(item, alias.name, module, seen):
                            return False
            if not isinstance(item, ast.Name) or item.id != name:
                continue
            if isinstance(item.ctx, ast.Load):
                if not self._harmless_use(item, scope, module, seen):
                    return False
            else:
                found = True
                if not self._assigned(item, module, seen):
                    return False
        return found and self._safe_in_inner_functions(name, scope, module, seen)

    def _safe_in_inner_functions(
        self, name: str, scope: Scope, module: _Module, seen: frozenset
    ) -> bool:
        """An inner function can still add outside data to a list declared further out."""
        for item in ast.walk(scope):
            if not isinstance(item, ast.Name) or item.id != name:
                continue
            inside = module.scope_of(item)
            if inside is scope or (
                isinstance(inside, Function) and self._binds(module, inside, name)
            ):
                continue
            if not self._harmless_use(item, scope, module, seen):
                return False
        return True

    def _imported(self, item: ast.ImportFrom, name: str, module: _Module, seen: frozenset) -> bool:
        folder = self.root
        if item.level:
            folder = module.path.parents[item.level - 1]
        target = self._load(folder.joinpath(*(item.module or "").split(".")).with_suffix(".py"))
        return target is not None and self._variable(name, target.tree, target, seen)

    def _assigned(self, target: ast.Name, module: _Module, seen: frozenset) -> bool:
        parent = module.parents[target]
        if isinstance(parent, ast.Assign | ast.AugAssign | ast.AnnAssign | ast.For):
            source = parent.iter if isinstance(parent, ast.For) else parent.value
            return self._constant(source, module, seen)
        if isinstance(parent, ast.Tuple | ast.List):
            statement = module.parents[parent]
            if isinstance(statement, ast.For):
                return self._constant(statement.iter, module, seen)
            if (
                isinstance(statement, ast.Assign)
                and isinstance(statement.value, ast.Tuple)
                and len(statement.value.elts) == len(parent.elts)
                and not any(isinstance(e, ast.Starred) for e in statement.value.elts + parent.elts)
            ):
                return self._constant(statement.value.elts[parent.elts.index(target)], module, seen)
        return False

    def _harmless_use(self, use: ast.Name, scope: Scope, module: _Module, seen: frozenset) -> bool:
        """A use must not put outside data into the variable, such as `clauses.append(name)`."""
        parent = module.parents[use]
        if isinstance(parent, ast.Attribute):
            call = module.parents[parent]
            if parent.attr in MUTATORS:
                return isinstance(call, ast.Call) and all(
                    self._constant(value, module, seen) for value in call.args
                )
            return parent.attr in KEEPS_CONSTANT | {"join", "format", "copy", "get"}
        if isinstance(parent, ast.Subscript) and not isinstance(parent.ctx, ast.Load):
            statement = module.parents[parent]
            return isinstance(statement, ast.Assign) and self._constant(
                statement.value, module, seen
            )
        if not self._is_list(use.id, scope, module):
            return True
        # A list that is passed on can be changed there.
        if isinstance(parent, ast.Call):
            return (
                isinstance(parent.func, ast.Attribute) and parent.func.attr in {"join", "append"}
            ) or (isinstance(parent.func, ast.Name) and parent.func.id in {"len", "bool", "tuple"})
        return not isinstance(
            parent,
            ast.Assign | ast.AnnAssign | ast.NamedExpr | ast.Return | ast.keyword | ast.Starred
            | ast.List | ast.Tuple | ast.Dict | ast.Set | ast.Yield,
        )  # fmt: skip

    @staticmethod
    def _is_list(name: str, scope: ast.AST, module: _Module) -> bool:
        """The variable may be a list or a dict, which can be changed in place."""
        for item in ast.walk(scope):
            if isinstance(item, ast.Name) and item.id == name and isinstance(item.ctx, ast.Store):
                parent = module.parents[item]
                value = getattr(parent, "value", None)
                if not isinstance(value, ast.Constant | ast.JoinedStr | ast.IfExp | ast.BinOp):
                    return True
        return False


def _names_otherwise(node: ast.AST, name: str) -> bool:
    """The name is bound by `except ... as`, `match`, `def` or `class`, not by an assignment."""
    return name in (getattr(node, "name", None), getattr(node, "rest", None)) and not isinstance(
        node, ast.alias
    )
