import ast
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from ._red_green_diff import _is_test

_TRACE_SCRIPT = r'''
import importlib.util
import json
import pathlib
import sys
import unittest
methods = json.loads(sys.argv[1])
root = pathlib.Path.cwd().resolve()
executed = {}
sys.path.insert(0, str(root))
def _tracer(frame, event, arg):
    if event == "line":
        try:
            path = pathlib.Path(frame.f_code.co_filename).resolve()
            rel = path.relative_to(root).as_posix()
        except Exception:
            return _tracer
        name = path.name
        if (path.suffix == ".py" and not rel.startswith(".sov-qa/")
                and not name.startswith("test_") and not name.endswith("_test.py")):
            executed.setdefault(rel, set()).add(int(frame.f_lineno))
    return _tracer
modules = {}
sys.settrace(_tracer)
try:
    for filename, qualname in methods:
        try:
            if filename not in modules:
                name = ".".join(pathlib.PurePosixPath(filename).with_suffix("").parts)
                spec = importlib.util.spec_from_file_location(name, filename)
                module = importlib.util.module_from_spec(spec)
                sys.modules[name] = module
                spec.loader.exec_module(module)
                modules[filename] = module
            suite = unittest.TestLoader().loadTestsFromName(qualname, modules[filename])
            suite.run(unittest.TestResult())
        except BaseException:
            pass
finally:
    sys.settrace(None)
print(json.dumps({key: sorted(value) for key, value in executed.items()}))
'''

_KIND_ORDER = {"raise": 0, "if": 1, "while": 2, "return": 3}


def _clear_pyc_safely(root, rel_path, safe_file_fn):
    try:
        target = safe_file_fn(root, rel_path)
        cache = target.parent / "__pycache__"
        if cache.exists() and not cache.is_symlink() and cache.resolve().is_relative_to(root.resolve()):
            resolved_cache = cache.resolve()
            for pyc in cache.glob("*.pyc"):
                if pyc.is_symlink():
                    continue
                try:
                    if pyc.resolve().parent != resolved_cache:
                        continue
                except (OSError, ValueError, RuntimeError):
                    continue
                pyc.unlink(missing_ok=True)
    except (OSError, ValueError, RuntimeError, TypeError, AttributeError):
        pass


def _mutate(source, kind, lineno, col_offset):
    tree = ast.parse(source)

    class Mutator(ast.NodeTransformer):
        done = False

        def _target(self, node):
            return (not self.done and getattr(node, "lineno", None) == lineno
                    and getattr(node, "col_offset", None) == col_offset)

        def visit_Raise(self, node):
            if kind == "raise" and self._target(node):
                self.done = True
                return ast.copy_location(ast.Pass(), node)
            return self.generic_visit(node)

        def visit_If(self, node):
            if kind == "if" and self._target(node):
                self.done = True
                node.test = ast.copy_location(
                    ast.UnaryOp(op=ast.Not(), operand=node.test), node.test)
                return node
            return self.generic_visit(node)

        def visit_While(self, node):
            if kind == "while" and self._target(node):
                self.done = True
                node.test = ast.copy_location(
                    ast.UnaryOp(op=ast.Not(), operand=node.test), node.test)
                return node
            return self.generic_visit(node)

        def visit_Return(self, node):
            if kind == "return" and self._target(node):
                self.done = True
                node.value = ast.copy_location(ast.Constant(value=None), node)
                return node
            return self.generic_visit(node)

    mutator = Mutator()
    mutated = mutator.visit(tree)
    if not mutator.done:
        return None
    ast.fix_missing_locations(mutated)
    return ast.unparse(mutated)


def find_candidate_mutants(source, executed_lines, max_per_file=20):
    if isinstance(source, bytes):
        source = source.decode("utf-8", errors="replace")
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    executed = set(executed_lines or [])
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Raise):
            kind = "raise"
        elif isinstance(node, ast.If):
            kind = "if"
        elif isinstance(node, ast.While):
            kind = "while"
        elif isinstance(node, ast.Return) and node.value is not None:
            kind = "return"
        else:
            continue
        if node.lineno in executed:
            found.append((_KIND_ORDER[kind], node.lineno, node.col_offset, kind))
    found.sort()
    mutants = []
    for _, lineno, col_offset, kind in found[:max_per_file]:
        code = _mutate(source, kind, lineno, col_offset)
        if code is not None:
            mutants.append((kind, lineno, col_offset, code))
    return mutants


def verify_tests_only_strengthening(base_tree, head_tree, new_methods, existing_methods,
                                    base_overlay_files, inspect_fn, run_fn, safe_file_fn,
                                    copy_file_fn, timeout_s, pass_env, max_mutants=60):
    new_methods = [tuple(item) for item in (new_methods or [])]
    existing_methods = [tuple(item) for item in (existing_methods or [])]
    killed_mutants = mutants_tested = crashed_mutants = 0

    def failure(reason):
        return False, dict(ok=False, stage="tests_only_no_new_mutant_killed",
                           reason=reason, killed_mutants=killed_mutants,
                           mutants_tested=mutants_tested,
                           crashed_mutants=crashed_mutants, head_exit_code=0)

    if not new_methods and not existing_methods:
        return failure("tests_only_no_new_mutant_killed: "
                       "no new or changed test methods were found")
    target_methods = list(dict.fromkeys([*new_methods, *existing_methods]))
    traced = {}
    try:
        result = run_fn([sys.executable, "-c", _TRACE_SCRIPT,
                         json.dumps(target_methods)], head_tree, timeout_s, pass_env)
        raw = result.stdout
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8", errors="replace")
        parsed = json.loads(raw.strip().splitlines()[-1])
        if isinstance(parsed, dict):
            traced = parsed
    except (subprocess.TimeoutExpired, RuntimeError, ValueError, OSError,
            IndexError, KeyError, TypeError, AttributeError):
        traced = {}
    mutants = []
    for rel in sorted(traced):
        if (not isinstance(rel, str) or not rel.endswith(".py") or _is_test(rel)
                or rel.startswith(".sov-qa/")):
            continue
        try:
            source = safe_file_fn(head_tree, rel).read_text(encoding="utf-8")
            lines = [int(item) for item in traced[rel]]
        except (OSError, ValueError, TypeError, RuntimeError):
            continue
        for kind, lineno, col_offset, code in find_candidate_mutants(source, lines):
            mutants.append((rel, kind, lineno, col_offset, code))
    mutants = mutants[:max_mutants]
    need_new = bool(new_methods)
    need_existing = bool(existing_methods)
    for rel, kind, lineno, col_offset, code in mutants:
        if not need_new and not need_existing:
            break
        mutants_tested += 1
        try:
            original = safe_file_fn(head_tree, rel).read_bytes()
        except (OSError, ValueError, RuntimeError):
            continue
        killed_this = False
        try:
            safe_file_fn(head_tree, rel).write_bytes(code.encode("utf-8"))
            _clear_pyc_safely(head_tree, rel, safe_file_fn)
            if need_new:
                try:
                    _, failures, errors = inspect_fn(
                        new_methods, [], head_tree, timeout_s, pass_env)
                    if any(t not in {item["test"] for item in errors} for t in failures):
                        need_new = False
                        killed_this = True
                    elif errors:
                        crashed_mutants += 1
                except (subprocess.TimeoutExpired, RuntimeError, ValueError, OSError):
                    crashed_mutants += 1
            if need_existing:
                try:
                    _, failures, errors = inspect_fn(
                        existing_methods, [], head_tree, timeout_s, pass_env)
                    head_failures = failures
                    head_error_tests = {item["test"] for item in errors}
                    if any(t not in head_error_tests for t in head_failures):
                        base_inspection_ok = False
                        base_passed = []
                        try:
                            with tempfile.TemporaryDirectory(
                                    prefix="sov-qa-mutate-") as tmp:
                                tmp_tree = Path(tmp) / "tree"
                                shutil.copytree(head_tree, tmp_tree, symlinks=True)
                                overlay = list(dict.fromkeys(
                                    [*(base_overlay_files or []),
                                     *[name for name, _ in existing_methods]]))
                                for name in overlay:
                                    if safe_file_fn(base_tree, name).is_file():
                                        copy_file_fn(base_tree, tmp_tree, name)
                                    else:
                                        safe_file_fn(tmp_tree, name).unlink(missing_ok=True)
                                _clear_pyc_safely(tmp_tree, rel, safe_file_fn)
                                for name in overlay:
                                    _clear_pyc_safely(tmp_tree, name, safe_file_fn)
                                base_passed, base_failures, base_errors = inspect_fn(
                                    existing_methods, [], tmp_tree, timeout_s, pass_env)
                                base_inspection_ok = True
                        except (subprocess.TimeoutExpired, RuntimeError,
                                ValueError, OSError):
                            base_inspection_ok = False
                            base_passed = []
                        if base_inspection_ok and any(
                                t in head_failures and t not in head_error_tests
                                and t in base_passed for t in head_failures):
                            need_existing = False
                            killed_this = True
                    elif errors:
                        crashed_mutants += 1
                except (subprocess.TimeoutExpired, RuntimeError, ValueError, OSError):
                    crashed_mutants += 1
        finally:
            try:
                safe_file_fn(head_tree, rel).write_bytes(original)
                _clear_pyc_safely(head_tree, rel, safe_file_fn)
            except (OSError, ValueError, RuntimeError):
                pass
        if killed_this:
            killed_mutants += 1
    if not need_new and not need_existing:
        return True, dict(ok=True, stage="tests_only_strengthening_verified",
                          killed_mutants=killed_mutants,
                          mutants_tested=mutants_tested,
                          crashed_mutants=crashed_mutants, head_exit_code=0)
    return failure("tests_only_no_new_mutant_killed: "
                   "changed tests did not kill a new product mutant")
