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
        return (
            isinstance(node.test, ast.Compare)
            and len(node.test.ops) == 1
            and len(node.test.comparators) == 1
            and isinstance(node.test.ops[0], (ast.Eq, ast.Is))
            and ast.dump(node.test.left) == ast.dump(node.test.comparators[0])
        )
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        name, args = node.func.attr, node.args
        if name in ("assertTrue", "assertFalse") and args and isinstance(args[0], ast.Constant):
            return bool(args[0].value) if name == "assertTrue" else (not bool(args[0].value))
        return name in ("assertEqual", "assertIs") and len(args) >= 2 and ast.dump(args[0]) == ast.dump(args[1])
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
    tree, findings = ast.parse(p.read_text(encoding="utf-8"), filename=str(p)), []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) or not node.name.startswith("test_"):
            continue
        loc = f"{p}:{node.lineno}:{node.name}"
        findings.extend(
            f"{tag}:{loc}" for cond, tag in (
                (_has_unjustified_skip(node), "unjustified_skip"),
                (not _has_real_assertion(node), "missing_real_assertion"),
                (_swallows_assertion_error(node), "swallows_exception"),
            ) if cond
        )
        findings.extend(f"tautological_assertion:{loc}" for sub in ast.walk(node) if _is_trivial_assert(sub))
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
