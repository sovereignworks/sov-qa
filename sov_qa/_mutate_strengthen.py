import ast
import io
import json
import shutil
import subprocess
import sys
import tempfile
import tokenize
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
        if not cache.exists() and not cache.is_symlink():
            return
        if cache.is_symlink() or not cache.resolve().is_relative_to(Path(root).resolve()):
            raise ValueError("unsafe_pycache_path")
        resolved_cache = cache.resolve()
        pycs = list(cache.glob("*.pyc"))
        for pyc in pycs:
            if pyc.is_symlink():
                raise ValueError("unsafe_pycache_path")
            try:
                resolved_pyc = pyc.resolve()
            except (OSError, RuntimeError):
                raise ValueError("unsafe_pycache_path") from None
            if not resolved_pyc.is_relative_to(resolved_cache):
                raise ValueError("unsafe_pycache_path")
        for pyc in pycs:
            pyc.unlink(missing_ok=True)
    except ValueError:
        raise
    except (OSError, RuntimeError, TypeError, AttributeError):
        pass


def _mutate(source_bytes, kind, lineno, col_offset):
    if isinstance(source_bytes, str):
        source_bytes = source_bytes.encode("utf-8")
    elif isinstance(source_bytes, (bytearray, memoryview)):
        source_bytes = bytes(source_bytes)
    elif not isinstance(source_bytes, bytes):
        return None
    try:
        encoding = tokenize.detect_encoding(io.BytesIO(source_bytes).readline)[0]
    except (SyntaxError, LookupError, ValueError, TypeError):
        return None
    if encoding not in ("utf-8", "utf-8-sig", "ascii"):
        return None
    bom = b""
    body = source_bytes
    if source_bytes.startswith(b"\xef\xbb\xbf"):
        bom = b"\xef\xbb\xbf"
        body = source_bytes[3:]
    try:
        tree = ast.parse(body)
    except (SyntaxError, ValueError):
        return None
    line_starts = []
    _acc = 0
    for _line in body.splitlines(keepends=True):
        line_starts.append(_acc)
        _acc += len(_line)

    def _offset(ln, col):
        if ln is None or col is None or ln < 1 or ln > len(line_starts):
            return None
        return line_starts[ln - 1] + col

    _kind_types = {"raise": ast.Raise, "if": ast.If, "while": ast.While, "return": ast.Return}
    _target_type = _kind_types.get(kind)
    if _target_type is None:
        return None
    node = None
    for _candidate in ast.walk(tree):
        if (isinstance(_candidate, _target_type)
                and getattr(_candidate, "lineno", None) == lineno
                and getattr(_candidate, "col_offset", None) == col_offset):
            node = _candidate
            break
    if node is None:
        return None
    if kind == "raise":
        if node.end_lineno is None or node.end_col_offset is None:
            return None
        start = _offset(node.lineno, node.col_offset)
        end = _offset(node.end_lineno, node.end_col_offset)
        if start is None or end is None or end < start:
            return None
        replacement = b"pass"
    elif kind in ("if", "while"):
        test = node.test
        if test.end_lineno is None or test.end_col_offset is None:
            return None
        if getattr(test, "lineno", None) is None or getattr(test, "col_offset", None) is None:
            return None
        start = _offset(test.lineno, test.col_offset)
        end = _offset(test.end_lineno, test.end_col_offset)
        if start is None or end is None or end < start:
            return None
        replacement = b"not (" + body[start:end] + b")"
    elif kind == "return":
        if node.value is None:
            return None
        value = node.value
        if value.end_lineno is None or value.end_col_offset is None:
            return None
        if getattr(value, "lineno", None) is None or getattr(value, "col_offset", None) is None:
            return None
        start = _offset(value.lineno, value.col_offset)
        end = _offset(value.end_lineno, value.end_col_offset)
        if start is None or end is None or end < start:
            return None
        replacement = b"None"
    else:
        return None
    mutated_body = body[:start] + replacement + body[end:]
    try:
        ast.parse(mutated_body)
    except (SyntaxError, ValueError):
        return None
    return bom + mutated_body


def find_candidate_mutants(source, executed_lines, max_per_file=20):
    if isinstance(source, str):
        source_bytes = source.encode("utf-8")
    elif isinstance(source, (bytearray, memoryview)):
        source_bytes = bytes(source)
    elif isinstance(source, bytes):
        source_bytes = source
    else:
        return []
    try:
        tree = ast.parse(source_bytes)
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
        code = _mutate(source_bytes, kind, lineno, col_offset)
        if code is not None:
            mutants.append((kind, lineno, col_offset, code))
    return mutants


def _base_has_any_test_files(base_tree):
    try:
        root = Path(base_tree)
        for path in root.rglob("*.py"):
            try:
                if path.is_symlink():
                    continue
                rel = path.relative_to(root).as_posix()
            except (OSError, ValueError, RuntimeError):
                continue
            if _is_test(rel):
                return True
    except (OSError, ValueError, RuntimeError, TypeError):
        return False
    return False


def verify_tests_only_strengthening(base_tree, head_tree, new_methods, existing_methods,
                                    base_overlay_files, inspect_fn, run_fn, safe_file_fn,
                                    copy_file_fn, timeout_s, pass_env, max_mutants=60,
                                    test_cmd=None, selected_test_files=None):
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
            source = safe_file_fn(head_tree, rel).read_bytes()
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
        mutated_bytes = code if isinstance(code, bytes) else code.encode("utf-8")
        killed_this = False
        try:
            safe_file_fn(head_tree, rel).write_bytes(mutated_bytes)
            _clear_pyc_safely(head_tree, rel, safe_file_fn)
            if need_new:
                try:
                    _, failures, errors = inspect_fn(
                        new_methods, [], head_tree, timeout_s, pass_env)
                    head_error_tests = {item["test"] for item in errors}
                    head_clean_failures = [t for t in failures if t not in head_error_tests]
                    if len(head_clean_failures) > 0:
                        base_survives = False
                        if test_cmd:
                            try:
                                with tempfile.TemporaryDirectory(
                                        prefix="sov-qa-mutate-base-") as tmp:
                                    tmp_base = Path(tmp) / "tree"
                                    shutil.copytree(base_tree, tmp_base, symlinks=True)
                                    _base_target = safe_file_fn(tmp_base, rel)
                                    _base_target.parent.mkdir(parents=True, exist_ok=True)
                                    _base_target.write_bytes(mutated_bytes)
                                    _clear_pyc_safely(tmp_base, rel, safe_file_fn)
                                    for _sel in (selected_test_files or []):
                                        if isinstance(_sel, str):
                                            _clear_pyc_safely(tmp_base, _sel, safe_file_fn)
                                    base_proc = run_fn(test_cmd, tmp_base, timeout_s, pass_env)
                                    base_survives = base_proc.returncode == 0
                            except (subprocess.TimeoutExpired, RuntimeError, OSError,
                                    ValueError, TypeError, AttributeError):
                                base_survives = False
                        if base_survives:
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
