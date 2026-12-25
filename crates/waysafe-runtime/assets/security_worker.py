#!/usr/bin/env python3
"""Read-only Python AST security analysis worker.

This worker performs conservative intraprocedural taint propagation. It emits
candidates with explicit source, data-flow, and sink evidence; it does not
claim exploitability or zero-day status.

WaySafe passes an explicit list of files (``--files``), so the worker analyzes
exactly the approved inventory. ``--target`` walks a folder on its own and is
only for standalone debugging.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator


IGNORED_DIRECTORIES = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "dist",
    "build",
    "vendor",
    "__pycache__",
}

SOURCE_CALLS = {
    "input",
    "request.get_json",
    "request.json.get",
    "request.args.get",
    "request.form.get",
    "request.values.get",
    "request.headers.get",
}

SOURCE_ATTRIBUTES = {
    "request.args",
    "request.form",
    "request.json",
    "request.data",
    "request.values",
    "request.headers",
    "sys.argv",
}

# Sanitization is context-dependent: numeric/boolean casts are safe across
# sink families, whereas shell-quoting helpers protect ONLY command sinks
# (shlex.quote leaves SQL quotes, Jinja braces, and '../' path segments intact).
UNIVERSAL_SANITIZERS = {
    "int",
    "float",
    "bool",
    "len",
}

SHELL_SANITIZERS = {
    "shlex.quote",
    "pipes.quote",
}

# Route parameters that represent framework/DI bindings rather than untrusted
# request parameters.
IGNORED_ROUTE_PARAMS = {
    "self",
    "cls",
    "request",
    "req",
    "response",
    "res",
    "db",
    "session",
    "conn",
    "connection",
    "cursor",
    "background_tasks",
}

# Receivers plausible for filesystem path operations on attribute calls.
PATH_RECEIVER_NAMES = {
    "path",
    "purepath",
    "posixpath",
    "windowspath",
    "os",
    "io",
    "flask",
    "shutil",
    "pathlib",
    "filepath",
    "file_path",
    "target",
    "base",
    "root",
    "dir",
    "directory",
    "file",
    "fp",
    "p",
}

# Terminal method names are only treated as SQL sinks when the receiver looks
# like a database handle; arbitrary ``something.query()`` objects are not.
DB_RECEIVER_NAMES = {
    "db",
    "database",
    "conn",
    "connection",
    "client",
    "pool",
    "cursor",
    "session",
    "engine",
    "mongo",
    "sqlite",
    "mysql",
    "pg",
    "knex",
    "sequelize",
    "prisma",
}


@dataclass(frozen=True)
class SinkRule:
    category: str
    title: str
    cwe: str
    severity: str
    description: str
    scenario: str
    remediation: str


SINKS: dict[str, SinkRule] = {
    "eval": SinkRule(
        "code_injection",
        "Potential untrusted Python evaluation",
        "CWE-95",
        "critical",
        "Attacker-controlled data reaches eval().",
        "An attacker may execute Python expressions with the service process privileges.",
        "Remove eval and parse a constrained data format.",
    ),
    "exec": SinkRule(
        "code_injection",
        "Potential untrusted Python execution",
        "CWE-94",
        "critical",
        "Attacker-controlled data reaches exec().",
        "An attacker may execute arbitrary Python statements.",
        "Remove dynamic execution and use explicit dispatch over an allowlist.",
    ),
    "os.system": SinkRule(
        "command_injection",
        "Potential command injection through os.system",
        "CWE-78",
        "high",
        "Attacker-controlled data reaches a shell command.",
        "An attacker may inject shell syntax and execute unintended commands.",
        "Use subprocess with shell=False and a fixed executable plus argument list.",
    ),
    "subprocess.getoutput": SinkRule(
        "command_injection",
        "Potential command injection through subprocess.getoutput",
        "CWE-78",
        "high",
        "Attacker-controlled data reaches an implicit shell.",
        "An attacker may inject shell syntax and execute unintended commands.",
        "Use subprocess.run with shell=False and a fixed argument list.",
    ),
    "subprocess.getstatusoutput": SinkRule(
        "command_injection",
        "Potential command injection through subprocess.getstatusoutput",
        "CWE-78",
        "high",
        "Attacker-controlled data reaches an implicit shell.",
        "An attacker may inject shell syntax and execute unintended commands.",
        "Use subprocess.run with shell=False and a fixed argument list.",
    ),
    "pickle.loads": SinkRule(
        "unsafe_deserialization",
        "Potential unsafe pickle deserialization",
        "CWE-502",
        "critical",
        "Attacker-controlled bytes reach pickle.loads().",
        "A crafted pickle stream may execute attacker-selected callables during deserialization.",
        "Do not accept pickle from untrusted sources; use JSON or another non-executable format.",
    ),
    "yaml.load": SinkRule(
        "unsafe_deserialization",
        "Potential unsafe YAML deserialization",
        "CWE-502",
        "high",
        "Attacker-controlled data reaches yaml.load().",
        "Unsafe constructors may instantiate attacker-controlled Python objects.",
        "Use yaml.safe_load or SafeLoader and restrict accepted schema.",
    ),
    "render_template_string": SinkRule(
        "template_injection",
        "Potential server-side template injection",
        "CWE-1336",
        "critical",
        "Attacker-controlled data reaches template source compilation.",
        "An attacker may evaluate template expressions and potentially reach code execution.",
        "Use fixed template files and pass untrusted values only as template variables.",
    ),
}

SUBPROCESS_SINKS = {"subprocess.run", "subprocess.call", "subprocess.Popen", "subprocess.check_output"}
SQL_METHODS = {"execute", "executemany", "query", "raw"}
PATH_METHODS = {"open", "send_file", "read_text", "write_text", "read_bytes", "write_bytes"}

SQL_RULE = SinkRule(
    "sql_injection",
    "Potential SQL injection",
    "CWE-89",
    "high",
    "Attacker-controlled data reaches a database execution method.",
    "An attacker may modify SQL structure and access or alter unauthorized data.",
    "Use parameterized SQL and bind untrusted values separately.",
)

SHELL_SUBPROCESS_RULE = SinkRule(
    "command_injection",
    "Potential command injection through shell-enabled subprocess",
    "CWE-78",
    "high",
    "Attacker-controlled data reaches a subprocess call with shell=True.",
    "An attacker may inject shell syntax and execute unintended commands.",
    "Set shell=False and pass a fixed executable and argument list.",
)

PATH_RULE = SinkRule(
    "path_traversal",
    "Potential attacker-controlled filesystem path",
    "CWE-22",
    "high",
    "Attacker-controlled data reaches a filesystem path operation.",
    "An attacker may escape the intended root and access arbitrary files.",
    "Resolve against a fixed root and verify the canonical result remains within it.",
)

NESTED_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)


@dataclass(frozen=True)
class Origin:
    line: int
    detail: str
    sanitized_for: frozenset[str] = frozenset()


class FunctionAnalyzer:
    def __init__(
        self,
        relative_path: str,
        source_lines: list[str],
        initial_taint: dict[str, Origin] | None = None,
    ) -> None:
        self.relative_path = relative_path
        self.source_lines = source_lines
        self.taint: dict[str, Origin] = dict(initial_taint) if initial_taint else {}
        self.findings: list[dict[str, Any]] = []

    def analyze(
        self,
        body: list[ast.stmt],
        route_parameters: list[tuple[str, int]] | None = None,
    ) -> None:
        if route_parameters:
            for name, lineno in route_parameters:
                self.taint[name] = Origin(lineno, f"Route parameter {name}")
        self._analyze_statements(body)

    def analyze_expression(self, expression: ast.expr) -> None:
        if isinstance(expression, ast.Call):
            self._inspect_call(expression)
        self._inspect_nested_scopes(expression)
        for call in iter_calls(expression):
            self._inspect_call(call)

    def _analyze_statements(self, statements: list[ast.stmt]) -> None:
        for statement in statements:
            if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._analyze_nested_function(statement)
                continue
            if isinstance(statement, ast.ClassDef):
                self._analyze_class(statement)
                continue

            if isinstance(statement, ast.If):
                self._inspect_expression(statement.test)
                then_taint = self._run_branch(statement.body, dict(self.taint))
                if statement.orelse:
                    else_taint = self._run_branch(statement.orelse, dict(self.taint))
                    self._merge_branches([then_taint, else_taint], exhaustive=True)
                else:
                    self._merge_branches([then_taint], exhaustive=False)
                continue

            if isinstance(statement, (ast.For, ast.AsyncFor)):
                self._inspect_expression(statement.iter)
                loop_taint = dict(self.taint)
                iter_origin = self._taint_origin(statement.iter)
                for name in assignment_names(statement.target):
                    if iter_origin:
                        loop_taint[name] = iter_origin
                    else:
                        loop_taint.pop(name, None)
                body_taint = self._run_branch(statement.body, loop_taint)
                branches = [body_taint]
                if statement.orelse:
                    branches.append(self._run_branch(statement.orelse, dict(self.taint)))
                self._merge_branches(branches, exhaustive=False)
                continue

            if isinstance(statement, ast.While):
                self._inspect_expression(statement.test)
                body_taint = self._run_branch(statement.body, dict(self.taint))
                branches = [body_taint]
                if statement.orelse:
                    branches.append(self._run_branch(statement.orelse, dict(self.taint)))
                self._merge_branches(branches, exhaustive=False)
                continue

            if isinstance(statement, ast.Try):
                try_taint = self._run_branch(statement.body, dict(self.taint))
                if statement.orelse:
                    try_taint = self._run_branch(statement.orelse, try_taint)
                branches = [try_taint]
                for handler in statement.handlers:
                    branches.append(self._run_branch(handler.body, dict(self.taint)))
                self._merge_branches(branches, exhaustive=bool(statement.handlers))
                if statement.finalbody:
                    self._analyze_statements(statement.finalbody)
                continue

            if isinstance(statement, (ast.With, ast.AsyncWith)):
                for item in statement.items:
                    self._inspect_expression(item.context_expr)
                    if item.optional_vars is not None:
                        origin = self._taint_origin(item.context_expr)
                        for name in assignment_names(item.optional_vars):
                            if origin:
                                self.taint[name] = origin
                            else:
                                self.taint.pop(name, None)
                self._analyze_statements(statement.body)
                continue

            if isinstance(statement, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
                self._track_assignment(statement)
            elif isinstance(statement, ast.AugAssign):
                origin = self._taint_origin(statement.value) or self._taint_origin(statement.target)
                if origin and isinstance(statement.target, ast.Name):
                    self.taint[statement.target.id] = origin

            self._inspect_nested_scopes(statement)
            for call in iter_calls(statement):
                self._inspect_call(call)

    def _run_branch(
        self,
        body: list[ast.stmt],
        branch_taint: dict[str, Origin],
    ) -> dict[str, Origin]:
        saved = self.taint
        self.taint = branch_taint
        try:
            self._analyze_statements(body)
            return self.taint
        finally:
            self.taint = saved

    def _merge_branches(
        self,
        branches: list[dict[str, Origin]],
        exhaustive: bool,
    ) -> None:
        if not branches:
            return
        if exhaustive:
            for key in list(self.taint.keys()):
                if all(key not in branch for branch in branches):
                    self.taint.pop(key, None)
        for branch in branches:
            for key, origin in branch.items():
                if key not in self.taint:
                    self.taint[key] = origin

    def _inspect_expression(self, expression: ast.expr) -> None:
        if isinstance(expression, ast.Call):
            self._inspect_call(expression)
        self._inspect_nested_scopes(expression)
        for call in iter_calls(expression):
            self._inspect_call(call)

    def _inspect_nested_scopes(self, root: ast.AST) -> None:
        for node in ast.iter_child_nodes(root):
            if isinstance(node, ast.Lambda):
                child_taint = dict(self.taint)
                for arg in [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]:
                    child_taint.pop(arg.arg, None)
                child = FunctionAnalyzer(self.relative_path, self.source_lines, child_taint)
                child.analyze_expression(node.body)
                self.findings.extend(child.findings)
            elif not isinstance(node, NESTED_SCOPES):
                self._inspect_nested_scopes(node)

    def _analyze_nested_function(
        self,
        node: ast.FunctionDef | ast.AsyncFunctionDef,
    ) -> None:
        child_taint = dict(self.taint)
        for arg in [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]:
            child_taint.pop(arg.arg, None)
        child = FunctionAnalyzer(self.relative_path, self.source_lines, child_taint)
        route_parameters = extract_route_parameters(node) if has_route_decorator(node) else []
        child.analyze(node.body, route_parameters)
        self.findings.extend(child.findings)

    def _analyze_class(self, node: ast.ClassDef) -> None:
        for item in node.body:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._analyze_nested_function(item)
            elif isinstance(item, ast.ClassDef):
                self._analyze_class(item)

    def _track_assignment(self, statement: ast.Assign | ast.AnnAssign | ast.NamedExpr) -> None:
        value = statement.value
        origin = self._taint_origin(value)
        targets: list[ast.expr]
        if isinstance(statement, ast.Assign):
            targets = statement.targets
        else:
            targets = [statement.target]
        for target in targets:
            for name in assignment_names(target):
                if origin:
                    self.taint[name] = origin
                else:
                    # Safe reassignment (e.g. x = "const" or x = int(x)) clears taint.
                    self.taint.pop(name, None)

    def _taint_origin(self, expression: ast.AST | None) -> Origin | None:
        if expression is None:
            return None
        if isinstance(expression, ast.Name):
            return self.taint.get(expression.id)
        if isinstance(expression, ast.Call):
            name = qualified_name(expression.func)
            if name in UNIVERSAL_SANITIZERS:
                return None
            if name in SHELL_SANITIZERS:
                for argument in [*expression.args, *[keyword.value for keyword in expression.keywords]]:
                    inner = self._taint_origin(argument)
                    if inner:
                        return Origin(
                            inner.line,
                            inner.detail,
                            inner.sanitized_for | {"command_injection"},
                        )
                return None
            if name in SOURCE_CALLS or (name.endswith(".get") and request_based(expression.func)):
                return Origin(expression.lineno, f"Untrusted input from {name}")
            for argument in [*expression.args, *[keyword.value for keyword in expression.keywords]]:
                origin = self._taint_origin(argument)
                if origin:
                    return origin
            # The arguments are done. Visiting them again would double the work at every
            # level of nested calls.
            return self._taint_origin(expression.func)
        if isinstance(expression, (ast.Attribute, ast.Subscript)):
            name = qualified_name(expression)
            if any(name == item or name.startswith(item + ".") for item in SOURCE_ATTRIBUTES):
                return Origin(getattr(expression, "lineno", 1), f"Untrusted input from {name}")
        for child in ast.iter_child_nodes(expression):
            origin = self._taint_origin(child)
            if origin:
                return origin
        return None

    def _inspect_call(self, call: ast.Call) -> None:
        name = qualified_name(call.func)

        rule: SinkRule | None = SINKS.get(name)
        subprocess_shell_false = False
        if name in SUBPROCESS_SINKS:
            if keyword_truthy(call, "shell"):
                rule = SHELL_SUBPROCESS_RULE
            else:
                # Even with shell=False, an attacker-controlled executable
                # (args[0] or args[0][0]) enables arbitrary command execution.
                rule = SHELL_SUBPROCESS_RULE
                subprocess_shell_false = True
        elif terminal_name(name) in SQL_METHODS and sql_receiver_matches(name):
            rule = SQL_RULE
        elif terminal_name(name) in PATH_METHODS and path_receiver_matches(call, name):
            rule = PATH_RULE

        if not rule:
            return
        if name == "yaml.load" and uses_safe_yaml_loader(call):
            return

        # For SQL sinks only the query-text argument is security sensitive:
        # taint in later positional or keyword arguments is the safe
        # parameter-binding pattern, not a finding.
        if rule is SQL_RULE:
            sensitive: list[ast.AST | None] = [call.args[0]] if call.args else []
        elif subprocess_shell_false:
            if not call.args:
                sensitive = []
            elif isinstance(call.args[0], (ast.List, ast.Tuple)):
                sensitive = [call.args[0].elts[0]] if call.args[0].elts else []
            else:
                sensitive = [call.args[0]]
        elif rule is PATH_RULE and isinstance(call.func, ast.Attribute):
            # Path helpers commonly operate on a tainted receiver:
            # Path(user_input).read_text().
            sensitive = [*call.args, *[kw.value for kw in call.keywords], call.func.value]
        else:
            sensitive = [*call.args, *[kw.value for kw in call.keywords]]

        tainted = next(
            (
                origin
                for origin in (self._taint_origin(item) for item in sensitive)
                if origin and rule.category not in origin.sanitized_for
            ),
            None,
        )
        if tainted:
            self.findings.append(
                make_finding(
                    self.relative_path,
                    call,
                    (tainted.line, tainted.detail),
                    name,
                    rule,
                    self.source_lines,
                )
            )


def sql_receiver_matches(name: str) -> bool:
    if "." not in name:
        return False
    receiver = terminal_name(name.rsplit(".", 1)[0])
    return receiver.lower() in DB_RECEIVER_NAMES


def path_receiver_matches(call: ast.Call, name: str) -> bool:
    # Bare builtins/imports like open(...) or send_file(...) are always checked.
    if isinstance(call.func, ast.Name):
        return name in {"open", "send_file"}
    if not isinstance(call.func, ast.Attribute):
        return False
    # Path(user_input).read_text() / (base / user_input).read_text()
    receiver_node = call.func.value
    if isinstance(receiver_node, ast.Call):
        callee = terminal_name(qualified_name(receiver_node.func)).lower()
        return callee in PATH_RECEIVER_NAMES or "path" in callee
    if isinstance(receiver_node, ast.BinOp) and isinstance(receiver_node.op, ast.Div):
        return True
    receiver = terminal_name(qualified_name(receiver_node)).lower()
    if not receiver:
        return False
    return (
        receiver in PATH_RECEIVER_NAMES
        or "path" in receiver
        or "file" in receiver
        or "dir" in receiver
    )


def extract_route_parameters(node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[tuple[str, int]]:
    args = [*node.args.posonlyargs, *node.args.args]
    defaults = node.args.defaults
    default_offset = len(args) - len(defaults)
    result: list[tuple[str, int]] = []
    for index, arg in enumerate(args):
        if arg.arg.lower() in IGNORED_ROUTE_PARAMS:
            continue
        default_index = index - default_offset
        if default_index >= 0:
            default_expr = defaults[default_index]
            if isinstance(default_expr, ast.Call) and terminal_name(qualified_name(default_expr.func)) in {
                "Depends",
                "Security",
            }:
                continue
        result.append((arg.arg, getattr(arg, "lineno", node.lineno)))
    return result


def iter_calls(root: ast.AST) -> Iterator[ast.Call]:
    """Yield calls in `root` without descending into nested scopes.

    Nested functions and lambdas are analyzed with their own inherited taint map;
    descending here would inspect them twice.
    """
    for node in ast.iter_child_nodes(root):
        if isinstance(node, NESTED_SCOPES):
            continue
        if isinstance(node, ast.Call):
            yield node
        yield from iter_calls(node)


def analyze_file(root: Path, file_path: Path) -> list[dict[str, Any]]:
    content = file_path.read_text(encoding="utf-8", errors="replace")
    tree = ast.parse(content, filename=str(file_path))
    relative = file_path.relative_to(root).as_posix()
    source_lines = content.splitlines()

    module = FunctionAnalyzer(relative, source_lines)
    module.analyze(tree.body)

    by_id: dict[str, dict[str, Any]] = {}
    for finding in module.findings:
        by_id.setdefault(finding["id"], finding)
    return list(by_id.values())


def make_finding(
    relative_path: str,
    call: ast.Call,
    origin: tuple[int, str],
    sink_name: str,
    rule: SinkRule,
    source_lines: list[str],
) -> dict[str, Any]:
    origin_line, origin_detail = origin
    sink_line = call.lineno
    fingerprint = hashlib.sha256(
        f"{rule.category}\0{relative_path}\0{sink_line}\0{sink_name}".encode()
    ).hexdigest()[:16]
    return {
        "id": fingerprint,
        "title": rule.title,
        "category": rule.category,
        "cwe": rule.cwe,
        "severity": rule.severity,
        "confidence": 0.86,
        "status": "candidate",
        "description": rule.description,
        "attackScenario": rule.scenario,
        "remediation": rule.remediation,
        "source": "python-ast-taint-hunter",
        "evidence": [
            {
                "kind": "source",
                "tool": "python-ast-taint-hunter",
                "detail": origin_detail,
                "file": relative_path,
                "line": origin_line,
                "snippet": line_at(source_lines, origin_line),
            },
            {
                "kind": "data_flow",
                "tool": "python-ast-taint-hunter",
                "detail": f"Intraprocedural AST taint propagation reaches {sink_name}.",
                "file": relative_path,
                "line": sink_line,
            },
            {
                "kind": "sink",
                "tool": "python-ast-taint-hunter",
                "detail": f"Dangerous sink: {sink_name}",
                "file": relative_path,
                "line": sink_line,
                "snippet": line_at(source_lines, sink_line),
            },
        ],
        "validation": [],
        "novelty": {"status": "not_checked", "sources": []},
        "tags": ["static-analysis", "ast", "intraprocedural-taint"],
    }


def qualified_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = qualified_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    if isinstance(node, ast.Subscript):
        return qualified_name(node.value)
    return ""


def terminal_name(name: str) -> str:
    return name.rsplit(".", 1)[-1]


def assignment_names(node: ast.AST) -> list[str]:
    if isinstance(node, ast.Name):
        return [node.id]
    if isinstance(node, (ast.Tuple, ast.List)):
        return [name for item in node.elts for name in assignment_names(item)]
    return []


def request_based(node: ast.AST) -> bool:
    return qualified_name(node).startswith("request.")


def keyword_truthy(call: ast.Call, keyword_name: str) -> bool:
    for keyword in call.keywords:
        if keyword.arg == keyword_name and isinstance(keyword.value, ast.Constant):
            return keyword.value.value is True
    return False


def uses_safe_yaml_loader(call: ast.Call) -> bool:
    safe_loaders = {"SafeLoader", "CSafeLoader", "BaseLoader"}
    if len(call.args) >= 2 and terminal_name(qualified_name(call.args[1])) in safe_loaders:
        return True
    for keyword in call.keywords:
        if keyword.arg == "Loader" and terminal_name(qualified_name(keyword.value)) in safe_loaders:
            return True
    return False


def has_route_decorator(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    return any(
        terminal_name(qualified_name(decorator.func if isinstance(decorator, ast.Call) else decorator))
        in {"route", "get", "post", "put", "patch", "delete", "api_route"}
        for decorator in node.decorator_list
    )


def line_at(lines: list[str], line: int) -> str:
    return lines[line - 1].strip()[:300] if 0 < line <= len(lines) else ""


def iter_python_files(root: Path):
    for path in root.rglob("*.py"):
        if any(part in IGNORED_DIRECTORIES for part in path.parts):
            continue
        if path.is_file() and not path.is_symlink():
            yield path


def manifest_files(root: Path, manifest_path: Path) -> list[Path]:
    payload = json.loads(manifest_path.read_text(encoding="utf-8"))
    relatives = payload["files"] if isinstance(payload, dict) else payload
    files = []
    for relative in relatives:
        candidate = (root / relative).resolve()
        if root not in candidate.parents and candidate != root:
            raise ValueError(f"Manifest path escapes the target root: {relative}")
        files.append(candidate)
    return sorted(files)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True)
    parser.add_argument("--files", help="JSON manifest of approved relative paths")
    args = parser.parse_args()
    root = Path(args.target).resolve()
    findings: list[dict[str, Any]] = []
    errors: list[str] = []
    files_analyzed = 0

    try:
        files = manifest_files(root, Path(args.files)) if args.files else sorted(iter_python_files(root))
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(json.dumps({"findings": [], "filesAnalyzed": 0, "errors": [f"Manifest error: {error}"]}))
        return 1

    for file_path in files:
        try:
            findings.extend(analyze_file(root, file_path))
            files_analyzed += 1
        except (OSError, SyntaxError, ValueError, RecursionError, MemoryError) as error:
            errors.append(f"Skipped {file_path.relative_to(root).as_posix()}: {error}")

    print(json.dumps({"findings": findings, "filesAnalyzed": files_analyzed, "errors": errors}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
