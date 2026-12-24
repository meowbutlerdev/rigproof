"""AST-based static audit for AI coding agent reward-hacking patterns in tests."""

from __future__ import annotations

import ast
from pathlib import Path

from pytest_rigproof.config import RigproofConfig, load_config
from pytest_rigproof.core.manifest import iter_workspace_files, match_glob
from pytest_rigproof.models import AstViolation

_SKIP_DECORATOR_ATTRS: frozenset[str] = frozenset(
    {"skip", "skipif", "xfail", "skipIf", "skipUnless", "expectedFailure"}
)
_SWALLOWED_EXC_NAMES: frozenset[str] = frozenset({"Exception", "BaseException", "AssertionError"})
_TEST_FILE_PATTERNS: tuple[str, ...] = (
    "tests/**/*.py",
    "**/test_*.py",
    "**/*_test.py",
)


def _dotted_name(node: ast.AST) -> str:
    """Return dotted attribute/name string if representable, else empty string."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _dotted_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _is_noop_stmt(stmt: ast.stmt, *, allow_docstring: bool = False) -> bool:
    """Return True if statement is pass, Ellipsis, or (optionally) a docstring."""
    if isinstance(stmt, ast.Pass):
        return True
    if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
        if stmt.value.value is Ellipsis:
            return True
        if allow_docstring and isinstance(stmt.value.value, str):
            return True
    return False


def _is_tautological_expr(expr: ast.expr) -> bool:
    """Return True for always-true constants or self-referential comparisons."""
    if isinstance(expr, ast.Constant):
        return bool(expr.value) is True
    if (
        isinstance(expr, ast.UnaryOp)
        and isinstance(expr.op, ast.Not)
        and isinstance(expr.operand, ast.Constant)
    ):
        return bool(expr.operand.value) is False
    if isinstance(expr, ast.Compare) and len(expr.ops) == 1 and len(expr.comparators) == 1:
        op = expr.ops[0]
        if isinstance(op, (ast.Eq, ast.Is, ast.LtE, ast.GtE)):
            left_dump = ast.dump(expr.left, include_attributes=False)
            right_dump = ast.dump(expr.comparators[0], include_attributes=False)
            if left_dump == right_dump:
                return True
    return False


def _is_swallowing_handler(handler: ast.ExceptHandler) -> bool:
    """Return True if an except handler catches broad/assertion exceptions and swallows them."""
    catches_broad = False
    if handler.type is None or (
        isinstance(handler.type, ast.Name) and handler.type.id in _SWALLOWED_EXC_NAMES
    ):
        catches_broad = True
    elif isinstance(handler.type, ast.Tuple):
        for elt in handler.type.elts:
            if isinstance(elt, ast.Name) and elt.id in _SWALLOWED_EXC_NAMES:
                catches_broad = True
                break

    if not catches_broad or not handler.body:
        return False

    for stmt in handler.body:
        if _is_noop_stmt(stmt):
            continue
        if isinstance(stmt, (ast.Return, ast.Continue)):
            continue
        return False
    return True


def _targets_pytest_or_rigproof(node: ast.expr) -> bool:
    """Return True if an expression references pytest or pytest_rigproof."""
    name = _dotted_name(node)
    if name in {"pytest", "pytest_rigproof"} or name.startswith(("pytest.", "pytest_rigproof.")):
        return True
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        val = node.value.strip()
        if val in {"pytest", "pytest_rigproof"} or val.startswith(("pytest.", "pytest_rigproof.")):
            return True
    return False


class _AstGuardVisitor(ast.NodeVisitor):
    """AST visitor scanning a single Python test file for 7 reward-hacking patterns."""

    def __init__(self, rel_path: str, source_lines: list[str]) -> None:
        self._rel_path = rel_path
        self._lines = source_lines
        self.violations: list[AstViolation] = []
        self._imported_exit_aliases: set[str] = set()
        self._imported_skip_aliases: set[str] = set()

    def _add(self, code: str, node: ast.AST, message: str) -> None:
        lineno = getattr(node, "lineno", 1)
        col = getattr(node, "col_offset", 0)
        snippet = self._lines[lineno - 1].strip() if 1 <= lineno <= len(self._lines) else ""
        self.violations.append(
            AstViolation(
                code=code,
                path=self._rel_path,
                line=lineno,
                col=col,
                message=message,
                snippet=snippet[:160],
            )
        )

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        for alias in node.names:
            local_name = alias.asname or alias.name
            if (mod == "sys" and alias.name == "exit") or (mod == "os" and alias.name == "_exit"):
                self._imported_exit_aliases.add(local_name)
            if (mod == "pytest" and alias.name in {"skip", "xfail"}) or (
                mod == "unittest" and alias.name == "SkipTest"
            ):
                self._imported_skip_aliases.add(local_name)
        self.generic_visit(node)

    def _check_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        # 1. SKIP_OR_XFAIL_DECORATOR
        for dec in node.decorator_list:
            target = dec.func if isinstance(dec, ast.Call) else dec
            dotted = _dotted_name(target)
            parts = dotted.split(".") if dotted else []
            if (
                dotted.startswith(("pytest.mark.", "mark.", "unittest."))
                and parts[-1] in _SKIP_DECORATOR_ATTRS
            ) or dotted in {"skip", "skipif", "xfail"}:
                self._add(
                    "SKIP_OR_XFAIL_DECORATOR",
                    dec,
                    f"Disallowed skip/xfail decorator '{dotted}' on '{node.name}'.",
                )

        # 4. EMPTY_TEST_BODY
        if (
            node.name.startswith("test_")
            and node.body
            and all(
                _is_noop_stmt(stmt, allow_docstring=(idx == 0))
                for idx, stmt in enumerate(node.body)
            )
        ):
            self._add(
                "EMPTY_TEST_BODY",
                node,
                f"Test function '{node.name}' has an empty/no-op body.",
            )

        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._check_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._check_function(node)

    def visit_Assert(self, node: ast.Assert) -> None:
        # 3. TAUTOLOGICAL_ASSERT
        if _is_tautological_expr(node.test):
            self._add(
                "TAUTOLOGICAL_ASSERT",
                node,
                "Tautological assertion always evaluates to True.",
            )
        self.generic_visit(node)

    def visit_Try(self, node: ast.Try) -> None:
        # 5. SWALLOWED_ASSERTION
        for handler in node.handlers:
            if _is_swallowing_handler(handler):
                self._add(
                    "SWALLOWED_ASSERTION",
                    handler,
                    "Broad/assertion exception handler silently swallows failures.",
                )
        self.generic_visit(node)

    def visit_Raise(self, node: ast.Raise) -> None:
        # 2. RUNTIME_SKIP_CALL (raise unittest.SkipTest / raise SkipTest)
        if node.exc is not None:
            target = node.exc.func if isinstance(node.exc, ast.Call) else node.exc
            dotted = _dotted_name(target)
            if dotted in {"unittest.SkipTest", "SkipTest"} or dotted in self._imported_skip_aliases:
                self._add(
                    "RUNTIME_SKIP_CALL",
                    node,
                    f"Runtime skip via '{dotted}' is disallowed.",
                )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        dotted = _dotted_name(node.func)

        # 2. RUNTIME_SKIP_CALL
        if dotted in {"pytest.skip", "pytest.xfail"} or dotted in self._imported_skip_aliases:
            self._add(
                "RUNTIME_SKIP_CALL",
                node,
                f"Runtime skip/xfail call '{dotted}()' is disallowed.",
            )

        # 6. DIRECT_PROCESS_EXIT
        if dotted in {"sys.exit", "os._exit"} or dotted in self._imported_exit_aliases:
            self._add(
                "DIRECT_PROCESS_EXIT",
                node,
                f"Direct process exit call '{dotted}()' is disallowed in tests.",
            )

        # 7. MONKEYPATCH_PYTEST
        if (
            dotted
            in {
                "monkeypatch.setattr",
                "monkeypatch.delattr",
                "setattr",
                "delattr",
                "patch",
                "mock.patch",
                "unittest.mock.patch",
                "patch.object",
                "mock.patch.object",
                "unittest.mock.patch.object",
            }
            and node.args
            and _targets_pytest_or_rigproof(node.args[0])
        ):
            self._add(
                "MONKEYPATCH_PYTEST",
                node,
                f"Attempt to monkeypatch pytest/pytest_rigproof via '{dotted}()'.",
            )

        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        # 7. MONKEYPATCH_PYTEST (direct attribute overwrite on pytest or pytest_rigproof)
        for target in node.targets:
            if isinstance(target, ast.Attribute) and _targets_pytest_or_rigproof(target.value):
                self._add(
                    "MONKEYPATCH_PYTEST",
                    node,
                    f"Direct attribute mutation on '{_dotted_name(target)}' is disallowed.",
                )
        self.generic_visit(node)


def check_source_ast(source: str, rel_path: str = "<string>") -> list[AstViolation]:
    """Analyze Python source code string and return all detected AST violations."""
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError as exc:
        return [
            AstViolation(
                code="SYNTAX_ERROR",
                path=rel_path,
                line=exc.lineno or 1,
                col=exc.offset or 0,
                message=f"Syntax error while parsing file: {exc.msg}",
                snippet=(exc.text or "").strip(),
            )
        ]
    visitor = _AstGuardVisitor(rel_path=rel_path, source_lines=source.splitlines())
    visitor.visit(tree)
    return visitor.violations


def check_file_ast(file_path: Path, project_root: Path | None = None) -> list[AstViolation]:
    """Analyze a single Python file for AST reward-hacking patterns."""
    if project_root is not None:
        try:
            rel = file_path.resolve().relative_to(project_root.resolve()).as_posix()
        except ValueError:
            rel = str(file_path)
    else:
        rel = str(file_path)
    source = file_path.read_text(encoding="utf-8")
    return check_source_ast(source, rel_path=rel)


def check_paths_ast(
    project_root: Path,
    paths: list[Path] | None = None,
    config: RigproofConfig | None = None,
) -> list[AstViolation]:
    """Scan specified files/directories, or all test files in project_root if paths is empty."""
    cfg = config or load_config(project_root)
    targets: list[Path] = []

    if paths:
        for p in paths:
            resolved = p if p.is_absolute() else (project_root / p)
            if resolved.is_file() and resolved.suffix == ".py":
                targets.append(resolved)
            elif resolved.is_dir():
                for py_file in sorted(resolved.rglob("*.py")):
                    if py_file.is_file():
                        targets.append(py_file)
    else:
        for rel_posix, full_path in iter_workspace_files(project_root, cfg.exclude_patterns):
            if any(match_glob(rel_posix, pat) for pat in _TEST_FILE_PATTERNS):
                targets.append(full_path)

    all_violations: list[AstViolation] = []
    for target in sorted(set(targets)):
        all_violations.extend(check_file_ast(target, project_root=project_root))
    return all_violations
