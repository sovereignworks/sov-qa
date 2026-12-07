"""Lean AST test hygiene gate preventing empty, tautological, or silent tests."""
from __future__ import annotations

import ast
import json
import sys
from pathlib import Path

_ASSERT_PREFIXES = ("assert",)


def _is_trivial_assert(node: ast.AST) -> bool:
    if isinstance(node, ast.Assert):
        if isinstance(node.test, ast.Constant) and bool(node.test.value):
            return True
        if (
            isinstance(node.test, ast.Compare)
            and len(node.test.ops) == 1
            and len(node.test.comparators) == 1
            and isinstance(node.test.ops[0], (ast.Eq, ast.Is))
        ):
            return ast.dump(node.test.left) == ast.dump(node.test.comparators[0])
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        name = node.func.attr
        if name == "assertTrue" and node.args:
            arg = node.args[0]
            if isinstance(arg, ast.Constant) and bool(arg.value):
                return True
        if name == "assertFalse" and node.args:
            arg = node.args[0]
            if isinstance(arg, ast.Constant) and not bool(arg.value):
                return True
        if (
            name in ("assertEqual", "assertIs")
            and len(node.args) >= 2
            and ast.dump(node.args[0]) == ast.dump(node.args[1])
        ):
            return True
    return False


def _has_real_assertion(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for sub in ast.walk(fn):
        if isinstance(sub, ast.Assert) and not _is_trivial_assert(sub):
            return True
        if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute):
            if sub.func.attr.startswith(_ASSERT_PREFIXES) and not _is_trivial_assert(sub):
                return True
            if sub.func.attr in ("fail", "raises"):
                return True
    return False


def _has_unjustified_skip(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in fn.decorator_list:
        if isinstance(dec, ast.Attribute) and dec.attr == "skip":
            return True
        if isinstance(dec, ast.Call):
            target = dec.func.attr if isinstance(dec.func, ast.Attribute) else getattr(dec.func, "id", "")
            if target == "skip":
                if not dec.args:
                    return True
                first = dec.args[0]
                if not isinstance(first, ast.Constant) or not str(first.value).strip():
                    return True
    return False


def _swallows_assertion_error(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for sub in ast.walk(fn):
        if isinstance(sub, ast.ExceptHandler):
            if sub.type is None:
                return True
            if (
                isinstance(sub.type, ast.Name)
                and sub.type.id in ("Exception", "BaseException", "AssertionError")
                and not any(isinstance(s, ast.Raise) for s in ast.walk(sub))
            ):
                return True
    return False


def check_test_file(path: str | Path) -> list[str]:
    p = Path(path)
    source = p.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(p))
    findings: list[str] = []

    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if not node.name.startswith("test_"):
            continue
        loc = f"{p}:{node.lineno}:{node.name}"
        if _has_unjustified_skip(node):
            findings.append(f"unjustified_skip:{loc}")
        if not _has_real_assertion(node):
            findings.append(f"missing_real_assertion:{loc}")
        if _swallows_assertion_error(node):
            findings.append(f"swallows_exception:{loc}")
        for sub in ast.walk(node):
            if _is_trivial_assert(sub):
                findings.append(f"tautological_assertion:{loc}")
    return findings


def main(argv: list[str] | None = None) -> int:
    paths = list(sys.argv[1:] if argv is None else argv)
    if not paths:
        print("usage: python3 -m sov_qa.test_gate <test_file.py>...", file=sys.stderr)
        return 2
    all_findings: list[str] = []
    for raw in paths:
        all_findings.extend(check_test_file(raw))
    print(json.dumps({"ok": not all_findings, "checked": len(paths), "findings": all_findings}, indent=2))
    return 0 if not all_findings else 1


if __name__ == "__main__":
    sys.exit(main())
