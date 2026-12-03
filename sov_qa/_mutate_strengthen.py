import ast
import contextlib
import hmac
import io
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import tokenize
from pathlib import Path

from ._env_scrub import build_scrubbed_env
from ._red_green_diff import _is_test

_TRACE_SCRIPT = r'''
import importlib.util
import json
import pathlib
import sys
import unittest
sys.dont_write_bytecode = True
methods = json.loads(sys.argv[1])
root = pathlib.Path.cwd().resolve()
executed = {}
sys.path.insert(0, str(root))
sys.path[:] = [str(root)] + [p for p in sys.path[1:] if p not in ("", ".")]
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

_RESULT_PATH_ENV = "SOV_QA_MUTATE_RESULT_PATH"
_RESULT_NONCE_ENV = "SOV_QA_MUTATE_RESULT_NONCE"

# Structured runner: result path and nonce arrive only via the inherited
# environment (never sys.argv) and are popped, together with a clearing of
# sys.argv[1:], at the very top of _run_all -- before any test module is
# imported or run. All original callables and violation state live in the
# private closure of _run_all; nothing sensitive is exposed as an attribute
# on __main__. In addition, an immutable sys.addaudithook (which cannot be
# removed and cannot be reached via builtins.open.__closure__ or
# _io.FileIO) blocks C-level reads of mutated files and of the private
# result file from test code.
_RUNNER_SCRIPT = r'''
def _run_all():
    import json
    import os
    import pathlib
    import sys

    # Runner control material exists in this process only until here.
    _result_path_raw = os.environ.pop("SOV_QA_MUTATE_RESULT_PATH", "")
    _nonce_value = os.environ.pop("SOV_QA_MUTATE_RESULT_NONCE", "")
    _argv_copy = list(sys.argv)
    del sys.argv[1:]

    import builtins
    import inspect
    import io
    import linecache
    import unittest

    sys.dont_write_bytecode = True
    _encode_basestring = json.encoder.encode_basestring
    _json_str = str
    _json_bool = bool
    _json_dict = dict
    _json_isinstance = isinstance
    def _encode_json(obj):
        if _json_isinstance(obj, _json_bool):
            return "true" if obj else "false"
        if _json_isinstance(obj, _json_str):
            return _encode_basestring(obj)
        if obj is None:
            return "null"
        if _json_isinstance(obj, _json_dict):
            return "{" + ",".join(_encode_basestring(_json_str(k)) + ":" + _encode_json(v) for k, v in obj.items()) + "}"
        return _encode_basestring(_json_str(obj))
    _os_replace = os.replace
    _os_fsync = os.fsync
    _in_test_execution = [False]
    result_path = pathlib.Path(_result_path_raw)
    nonce = _nonce_value
    methods = json.loads(_argv_copy[1]) if len(_argv_copy) > 1 else []
    mutated = json.loads(_argv_copy[2]) if len(_argv_copy) > 2 else []
    root = pathlib.Path.cwd().resolve()
    _state = {"violated": False, "detail": ""}
    _audit_state = {"violated": False, "detail": ""}
    _orig_open = builtins.open
    _orig_io_open = io.open
    _orig_os_open = os.open
    _orig_os_read = os.read
    _orig_read_text = pathlib.Path.read_text
    _orig_read_bytes = pathlib.Path.read_bytes
    _orig_getsource = inspect.getsource
    _orig_getsourcelines = inspect.getsourcelines
    _orig_getlines = linecache.getlines
    _fd_paths = {}

    def _is_mutated(path):
        try:
            resolved = pathlib.Path(path).resolve()
        except Exception:
            return False
        for item in mutated:
            try:
                if resolved == (root / item).resolve():
                    return True
            except Exception:
                pass
        return False

    _mutated_resolved = set()
    for _item in mutated:
        try:
            _mutated_resolved.add((root / _item).resolve())
        except Exception:
            pass
    _mutated_resolved = frozenset(_mutated_resolved)
    _tmp_result_path = result_path.with_suffix(result_path.suffix + ".tmp")
    _result_resolved = set()
    for _candidate in (result_path, _tmp_result_path):
        try:
            _result_resolved.add(_candidate.resolve())
        except Exception:
            pass

    def _audit_path_text(path):
        try:
            if isinstance(path, int):
                return None
            if isinstance(path, (bytes, bytearray)):
                return os.fsdecode(bytes(path))
            return os.fspath(path)
        except Exception:
            return None

    def _audit_resolved(path):
        text = _audit_path_text(path)
        if text is None:
            return None
        try:
            return pathlib.Path(text).resolve()
        except Exception:
            return None

    def _is_result_path(path):
        resolved = _audit_resolved(path)
        return resolved is not None and resolved in _result_resolved

    def _is_proc_sensitive(path):
        text = _audit_path_text(path)
        if text is None:
            return False
        parts = [part for part in text.replace("\\", "/").split("/") if part]
        if len(parts) >= 3 and parts[0] == "proc" and parts[-1] in ("environ", "cmdline"):
            return parts[1] in ("self", "thread-self") or parts[1].isdigit()
        return False

    def _audit_test_caller():
        # True when a repository (test/product) frame triggered this open
        # other than through a genuine importlib module load. Stdlib and
        # importlib frames are skipped; "<string>" is this runner itself.
        importlib_loading = False
        frame = None
        try:
            try:
                frame = sys._getframe(1)
            except ValueError:
                return False
            while frame is not None:
                filename = frame.f_code.co_filename or ""
                func = frame.f_code.co_name or ""
                if "importlib" in filename:
                    if func in ("_load", "_load_unlocked", "_find_and_load",
                                "_find_and_load_unlocked", "_load_module_shim",
                                "exec_module", "load_module"):
                        importlib_loading = True
                    frame = frame.f_back
                    continue
                if not filename or filename.startswith("<"):
                    frame = frame.f_back
                    continue
                try:
                    resolved = pathlib.Path(filename).resolve()
                except Exception:
                    frame = frame.f_back
                    continue
                parts = resolved.parts
                if "importlib" in parts:
                    if func in ("_load", "_load_unlocked", "_find_and_load",
                                "_find_and_load_unlocked", "_load_module_shim",
                                "exec_module", "load_module"):
                        importlib_loading = True
                    frame = frame.f_back
                    continue
                try:
                    if resolved.is_relative_to(root):
                        return not importlib_loading
                except Exception:
                    pass
                is_stdlib = False
                for _prefix in (getattr(sys, "prefix", ""), getattr(sys, "base_prefix", ""),
                                getattr(sys, "exec_prefix", ""), getattr(sys, "base_exec_prefix", "")):
                    if _prefix:
                        try:
                            if resolved.is_relative_to(pathlib.Path(_prefix).resolve()):
                                is_stdlib = True
                                break
                        except Exception:
                            pass
                if is_stdlib:
                    frame = frame.f_back
                    continue
                frame = frame.f_back
            return False
        finally:
            del frame

    def _audit_permits_read(mode, flags):
        if isinstance(mode, str) and mode:
            if "+" in mode:
                return True
            if "r" in mode:
                return True
            return not any(ch in mode for ch in ("w", "a", "x"))
        if isinstance(flags, int):
            try:
                return (flags & getattr(os, "O_ACCMODE", 3)) != getattr(os, "O_WRONLY", 1)
            except Exception:
                return True
        return True

    _internal_codes = set()
    _internal_codes_frozen = [frozenset()]

    def _audit_hook(event, args):
        try:
            if event == "sys._getframe":
                if _in_test_execution[0] and args:
                    _target_frame = args[0]
                    try:
                        if _target_frame.f_code in _internal_codes_frozen[0]:
                            return
                        _target_filename = getattr(_target_frame.f_code, "co_filename", "") or ""
                        _target_name = getattr(_target_frame.f_code, "co_name", "") or ""
                        try:
                            _root_text = os.path.abspath(str(root))
                            _inside_root = os.path.commonpath([os.path.abspath(_target_filename), _root_text]) == _root_text
                        except Exception:
                            _inside_root = False
                        _denied = _target_filename == "<string>" or _target_name == "_run_all" or _inside_root
                        if _denied:
                            _audit_state["violated"] = True
                            _audit_state["detail"] = "source_introspection_violation: runner_frame_access_denied"
                            raise PermissionError("runner_frame_access_denied")
                    finally:
                        del _target_frame
                return
            if event in ("open", "os.open"):
                if not args:
                    return
                path = args[0]
                if _audit_path_text(path) is None:
                    return
                mode = None
                flags = None
                if event == "os.open":
                    if len(args) > 1 and isinstance(args[1], int):
                        flags = args[1]
                else:
                    if len(args) > 1 and isinstance(args[1], str):
                        mode = args[1]
                    elif len(args) > 1 and isinstance(args[1], int):
                        flags = args[1]
                    if mode is not None and len(args) > 2 and isinstance(args[2], int):
                        flags = args[2]
                sensitive_result = _is_result_path(path) or _is_proc_sensitive(path)
                resolved = _audit_resolved(path)
                sensitive_mutated = resolved is not None and resolved in _mutated_resolved
                if not sensitive_result and not sensitive_mutated:
                    return
                if sensitive_mutated and not sensitive_result:
                    if not _audit_permits_read(mode, flags):
                        return
                if not _audit_test_caller():
                    return
                if sensitive_mutated:
                    _audit_state["violated"] = True
                    _audit_state["detail"] = "source_introspection_violation: %s" % (path,)
                    raise PermissionError(_audit_state["detail"])
                raise PermissionError("runner_result_access_denied: %s" % (path,))
            elif event in ("os.unlink", "os.remove", "os.rename", "os.replace"):
                if not args:
                    return
                targets = [args[0]]
                if event in ("os.rename", "os.replace") and len(args) > 1:
                    targets.append(args[1])
                for _target in targets:
                    if _is_result_path(_target) and _audit_test_caller():
                        raise PermissionError("runner_result_access_denied: %s" % (_target,))
                return
        except PermissionError:
            raise
        except Exception:
            return

    # Immutable for the life of this process; installed before any test
    # module is imported and before the Python-level wrappers below.
    sys.addaudithook(_audit_hook)

    def _has_repo_caller():
        try:
            frame = sys._getframe(2)
        except ValueError:
            return False
        try:
            while frame is not None:
                filename = frame.f_code.co_filename or ""
                if filename and not filename.startswith("<"):
                    try:
                        resolved = pathlib.Path(filename).resolve()
                    except Exception:
                        resolved = None
                    if resolved is not None:
                        # Repo membership is checked FIRST: a repository
                        # under sys.prefix is still a repo caller, never a
                        # stdlib caller.
                        try:
                            if resolved.is_relative_to(root):
                                return True
                        except Exception:
                            pass
                        is_stdlib = False
                        for _prefix in (getattr(sys, "prefix", ""), getattr(sys, "base_prefix", ""), getattr(sys, "exec_prefix", ""), getattr(sys, "base_exec_prefix", "")):
                            if _prefix:
                                try:
                                    if resolved.is_relative_to(pathlib.Path(_prefix).resolve()):
                                        is_stdlib = True
                                        break
                                except Exception:
                                    pass
                        if not is_stdlib:
                            # Non-stdlib, non-repo code (site-packages of
                            # the test run) is not trusted either when it
                            # is executing inside this tree's process on
                            # behalf of tests; only genuine stdlib frames
                            # are exempt, handled above.
                            pass
                frame = frame.f_back
            return False
        finally:
            del frame

    def _violate(path):
        if not _has_repo_caller():
            return
        _state["violated"] = True
        _state["detail"] = "source_introspection_violation: %s" % (path,)
        raise PermissionError(_state["detail"])

    def _mode_permits_read(mode):
        m = str(mode)
        # Any "+" mode permits reading, as does r; write-only requires
        # exactly one of w/a/x with no "+" and no "r".
        if "+" in m:
            return True
        if "r" in m:
            return True
        return not any(ch in m for ch in ("w", "a", "x"))

    def _guarded_open(file, mode="r", *args, **kwargs):
        if _mode_permits_read(mode) and _is_mutated(file):
            _violate(file)
        return _orig_open(file, mode, *args, **kwargs)

    def _guarded_io_open(file, mode="r", *args, **kwargs):
        if _mode_permits_read(mode) and _is_mutated(file):
            _violate(file)
        return _orig_io_open(file, mode, *args, **kwargs)

    def _guarded_os_open(path, flags, *args, **kwargs):
        try:
            accmode = flags & getattr(os, "O_ACCMODE", 3)
        except Exception:
            accmode = 0
        # O_RDONLY (0) and O_RDWR both permit reading; only O_WRONLY is
        # write-only.
        permits_read = accmode != getattr(os, "O_WRONLY", 1)
        if permits_read and _is_mutated(path):
            _violate(path)
        fd = _orig_os_open(path, flags, *args, **kwargs)
        try:
            _fd_paths[fd] = pathlib.Path(path)
        except Exception:
            pass
        return fd

    def _guarded_os_read(fd, count):
        target = None
        try:
            target = _fd_paths.get(fd)
        except Exception:
            target = None
        if target is None:
            try:
                link = os.readlink("/proc/self/fd/%d" % (fd,))
                if link:
                    target = pathlib.Path(link)
            except Exception:
                target = None
        if target is not None and _is_mutated(target):
            _violate(target)
        return _orig_os_read(fd, count)

    def _guarded_read_text(self, *args, **kwargs):
        if _is_mutated(self):
            _violate(self)
        return _orig_read_text(self, *args, **kwargs)

    def _guarded_read_bytes(self):
        if _is_mutated(self):
            _violate(self)
        return _orig_read_bytes(self)

    def _object_file(obj):
        try:
            return inspect.getfile(obj)
        except Exception:
            return None

    def _guarded_getsource(obj, *args, **kwargs):
        target = _object_file(obj)
        if target is not None and _is_mutated(target):
            _violate(target)
        return _orig_getsource(obj, *args, **kwargs)

    def _guarded_getsourcelines(obj, *args, **kwargs):
        target = _object_file(obj)
        if target is not None and _is_mutated(target):
            _violate(target)
        return _orig_getsourcelines(obj, *args, **kwargs)

    def _guarded_getlines(filename, *args, **kwargs):
        if _is_mutated(filename):
            _violate(filename)
        return _orig_getlines(filename, *args, **kwargs)

    builtins.open = _guarded_open
    io.open = _guarded_io_open
    os.open = _guarded_os_open
    os.read = _guarded_os_read
    pathlib.Path.read_text = _guarded_read_text
    pathlib.Path.read_bytes = _guarded_read_bytes
    inspect.getsource = _guarded_getsource
    inspect.getsourcelines = _guarded_getsourcelines
    linecache.getlines = _guarded_getlines
    _internal_codes.update(fn.__code__ for fn in (_audit_hook, _audit_test_caller, _has_repo_caller, _violate, _guarded_open, _guarded_io_open, _guarded_os_open, _guarded_os_read, _guarded_read_text, _guarded_read_bytes, _guarded_getsource, _guarded_getsourcelines, _guarded_getlines))
    _internal_codes_frozen[0] = frozenset(_internal_codes)

    sys.path.insert(0, str(root))
    _in_test_execution[0] = True
    results = {}
    modules = {}

    def _module_for(filename):
        if filename in modules:
            return modules[filename]
        import importlib.util
        pure = pathlib.PurePosixPath(filename)
        parts = list(pure.with_suffix("").parts)
        name_parts = list(parts)
        if parts and parts[-1] == "__init__":
            name_parts = parts[:-1]
        name = ".".join(name_parts) if name_parts else pure.stem
        spec = importlib.util.spec_from_file_location(name, str(root / filename))
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
        modules[filename] = module
        return module

    def _flatten(suite):
        out = []
        for item in suite:
            if isinstance(item, unittest.TestSuite):
                out.extend(_flatten(item))
            else:
                out.append(item)
        return out

    _in_test_execution[0] = True
    try:
        for filename, qualname in methods:
            label = "%s::%s" % (filename, qualname)
            try:
                module = _module_for(filename)
                suite = unittest.TestLoader().loadTestsFromName(qualname, module)
                tests = _flatten(suite)
                if not tests:
                    results[label] = "error"
                    continue
                status = "pass"
                for test in tests:
                    single = unittest.TestSuite([test])
                    outcome = unittest.TestResult()
                    single.run(outcome)
                    if outcome.testsRun != 1:
                        status = "error"
                        break
                    if outcome.skipped:
                        status = "skip"
                        break
                    if outcome.unexpectedSuccesses:
                        status = "fail"
                        break
                    if outcome.expectedFailures:
                        status = "skip"
                        break
                    if outcome.failures:
                        status = "fail"
                        break
                    if outcome.errors:
                        status = "error"
                        break
                results[label] = status
            except BaseException:
                results[label] = "error"
    finally:
        _in_test_execution[0] = False

    payload = {
        "results": results,
        "source_introspection_violation": bool(_state["violated"] or _audit_state["violated"]),
        "violation": _state["detail"] or _audit_state["detail"],
        "nonce": nonce,
    }
    tmp_path = result_path.with_suffix(result_path.suffix + ".tmp")
    try:
        with _orig_open(str(tmp_path), "w", encoding="utf-8") as handle:
            handle.write(_encode_json(payload))
        _os_replace(str(tmp_path), str(result_path))
    finally:
        # Never leave the .tmp behind, including interrupted writes.
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass

_run_all()
'''

# Discovery script: real unittest discovery inside the (disposable) tree so
# inherited tests, imported TestCase subclasses and load_tests hooks are all
# inventoried. Prints exactly one JSON object on the last stdout line:
# {"ok": bool, "methods": [...], "errors": [...]}. ok is False on ANY
# discovery exception, on any _FailedTest, on any test whose defining
# module lies outside the tree, on any test that cannot be faithfully
# reconstructed from (file, Class.method) -- e.g. load_tests custom
# instances or duplicates -- and on pytest-style functions that unittest
# discovery would silently omit. Nothing is silently swallowed or dropped.
_DISCOVER_SCRIPT = r'''
def _discover_all():
    import json
    import pathlib
    import sys
    import unittest
    sys.dont_write_bytecode = True
    root = pathlib.Path.cwd().resolve()
    sys.path.insert(0, str(root))
    found = {}
    errors = []
    ok = True
    def _fail(message):
        nonlocal ok
        ok = False
        errors.append(str(message))
    def _flatten(suite, out):
        if type(suite) is not unittest.TestSuite:
            _fail("custom TestSuite subclass is not faithfully reconstructible: %r" % (suite,))
            return
        for item in suite:
            if isinstance(item, unittest.TestSuite):
                _flatten(item, out)
            else:
                out.append(item)
    for pattern in ("test*.py", "*_test.py"):
        try:
            suite = unittest.defaultTestLoader.discover(
                start_dir=str(root), pattern=pattern, top_level_dir=str(root))
        except BaseException as exc:
            _fail("discovery failed for pattern %s: %r" % (pattern, exc))
            continue
        tests = []
        try:
            _flatten(suite, tests)
        except BaseException as exc:
            _fail("discovery flatten failed for pattern %s: %r" % (pattern, exc))
            continue
        seen_in_pattern = set()
        for test in tests:
            try:
                if type(test).__name__ == "_FailedTest":
                    _fail("discovery _FailedTest: %s" % (test.id(),))
                    continue
                try:
                    method_name = test._testMethodName
                except BaseException as exc:
                    _fail("discovered test is not reconstructible by name: %r (%r)" % (test, exc))
                    continue
                if not isinstance(method_name, str) or not method_name:
                    _fail("discovered test has no method name: %r" % (test,))
                    continue
                cls = type(test)
                module = sys.modules.get(cls.__module__)
                if cls.__init__ is not unittest.TestCase.__init__:
                    _fail("discovered test class overrides __init__: %s.%s" % (cls.__module__, cls.__name__))
                    continue
                if callable(getattr(module, "load_tests", None)):
                    _fail("discovered test module defines custom load_tests hook: %s" % (cls.__module__,))
                    continue
                filename = getattr(module, "__file__", None)
                if not filename:
                    _fail("discovered test has no defining module file: %s.%s" % (cls.__module__, cls.__name__))
                    continue
                try:
                    resolved = pathlib.Path(filename).resolve()
                    rel = resolved.relative_to(root).as_posix()
                except BaseException:
                    _fail("discovered test module lies outside repository: %s (%s)" % (cls.__module__, filename))
                    continue
                qualname = "%s.%s" % (cls.__name__, method_name)
                key = (rel, qualname)
                if key in seen_in_pattern:
                    _fail("duplicate discovered test loses custom instance/suite behaviour: %s::%s" % key)
                    continue
                seen_in_pattern.add(key)
                found[key] = True
            except BaseException as exc:
                _fail("discovery test inspection failed: %r" % (exc,))
                continue
    for _mod in list(sys.modules.values()):
        try:
            _mod_file = getattr(_mod, "__file__", None)
            if not _mod_file:
                continue
            try:
                pathlib.Path(_mod_file).resolve().relative_to(root)
            except BaseException:
                continue
            if callable(getattr(_mod, "load_tests", None)):
                _fail("module defines custom load_tests hook: %s" % (getattr(_mod, "__name__", _mod_file),))
        except BaseException:
            continue
    # Mixed unittest/pytest suites: pytest-style functions are not unittest
    # tests, so silently omitting them would falsify the inventory.
    try:
        import ast as _ast
        candidates = set(root.rglob("test*.py")) | set(root.rglob("*_test.py"))
        for candidate in sorted(candidates, key=lambda item: str(item)):
            if ".sov-qa" in candidate.parts:
                continue
            try:
                if candidate.is_symlink():
                    continue
                tree_ast = _ast.parse(candidate.read_bytes().decode("utf-8", errors="replace"))
            except BaseException as exc:
                _fail("pytest scan failed for %s: %r" % (candidate, exc))
                continue
            for stmt in tree_ast.body:
                if isinstance(stmt, (_ast.FunctionDef, _ast.AsyncFunctionDef)) and stmt.name.startswith("test_"):
                    _fail("pytest-style test not inventoried by unittest: %s::%s" % (candidate, stmt.name))
                elif isinstance(stmt, _ast.ClassDef) and stmt.name.startswith("Test"):
                    is_unittest = False
                    for base in stmt.bases:
                        base_name = ""
                        if isinstance(base, _ast.Name):
                            base_name = base.id
                        elif isinstance(base, _ast.Attribute):
                            base_name = base.attr
                        if base_name == "TestCase" or base_name.endswith("TestCase"):
                            is_unittest = True
                            break
                    if not is_unittest:
                        for item in stmt.body:
                            if isinstance(item, (_ast.FunctionDef, _ast.AsyncFunctionDef)) and item.name.startswith("test_"):
                                _fail("pytest-style test not inventoried by unittest: %s::%s.%s" % (candidate, stmt.name, item.name))
    except BaseException as exc:
        _fail("pytest scan failed: %r" % (exc,))
    print(json.dumps({"ok": bool(ok and not errors),
                      "methods": sorted(found.keys()), "errors": errors}))
_discover_all()
'''

_KIND_ORDER = {"raise": 0, "if": 1, "while": 2, "return": 3}


def _physical_splitlines_keepends(text):
    """Split only on physical Python newlines: \\r\\n, \\n, \\r.

    str.splitlines() also splits on \\u2028, \\x85, \\v, \\f etc., which
    Python's tokenizer/AST does not treat as line breaks; using it would
    corrupt byte-offset mapping for such characters inside strings.
    """
    lines = []
    start = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\r":
            if i + 1 < n and text[i + 1] == "\n":
                lines.append(text[start:i + 2])
                i += 2
            else:
                lines.append(text[start:i + 1])
                i += 1
            start = i
        elif ch == "\n":
            lines.append(text[start:i + 1])
            i += 1
            start = i
        else:
            i += 1
    if start < n:
        lines.append(text[start:])
    elif n == 0:
        pass
    return lines


def _clear_pyc_safely(root, rel_path, safe_file_fn):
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


def _detect_encoding(source_bytes):
    encoding = tokenize.detect_encoding(io.BytesIO(source_bytes).readline)[0]
    return encoding or "utf-8"


def _mutate(source_bytes, kind, lineno, col_offset):
    if isinstance(source_bytes, str):
        source_bytes = source_bytes.encode("utf-8")
    elif isinstance(source_bytes, (bytearray, memoryview)):
        source_bytes = bytes(source_bytes)
    elif not isinstance(source_bytes, bytes):
        return None
    try:
        encoding = _detect_encoding(source_bytes)
    except (SyntaxError, LookupError, ValueError, TypeError):
        return None
    try:
        tree = ast.parse(source_bytes)
    except (SyntaxError, ValueError):
        return None
    bom = b""
    body = source_bytes
    if body.startswith(b"\xef\xbb\xbf"):
        bom = b"\xef\xbb\xbf"
        body = body[3:]
        if encoding in ("utf-8-sig",):
            encoding = "utf-8"
    try:
        text = body.decode(encoding)
    except (UnicodeDecodeError, LookupError, ValueError):
        return None
    text_lines = _physical_splitlines_keepends(text)
    encoded_lines = []
    for line in text_lines:
        try:
            encoded_lines.append(line.encode(encoding))
        except (UnicodeEncodeError, LookupError):
            return None
    line_starts = []
    _acc = 0
    for enc_line in encoded_lines:
        line_starts.append(_acc)
        _acc += len(enc_line)

    def _offset(ln, utf8_col):
        if ln is None or utf8_col is None or ln < 1 or ln > len(text_lines):
            return None
        line_text = text_lines[ln - 1]
        try:
            utf8_prefix = line_text.encode("utf-8")[:utf8_col]
            prefix_text = utf8_prefix.decode("utf-8")
            prefix_bytes = prefix_text.encode(encoding)
        except (UnicodeDecodeError, UnicodeEncodeError, LookupError):
            return None
        return line_starts[ln - 1] + len(prefix_bytes)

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
    for _, lineno, col_offset, kind in found:
        if max_per_file is not None and len(mutants) >= max_per_file:
            break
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


def _label(filename, qualname):
    return f"{filename}::{qualname}"


def _labels(methods):
    return [_label(f, q) for f, q in methods]


def _extract_label(item):
    if isinstance(item, str):
        return item
    if isinstance(item, dict):
        value = item.get("test") or item.get("label") or item.get("id")
        return value if isinstance(value, str) else None
    value = getattr(item, "test", None)
    return value if isinstance(value, str) else None


def _has_violation(errors, *extra):
    haystacks = []
    for item in list(errors or []):
        try:
            haystacks.append(json.dumps(item, default=str) if not isinstance(item, str) else item)
        except (TypeError, ValueError):
            haystacks.append(str(item))
    for item in extra:
        if item:
            haystacks.append(str(item))
    return any("source_introspection_violation" in h for h in haystacks)


def _status_from_inspect(passed, failures, errors, methods):
    status = {}
    passed_set = set()
    for item in passed or []:
        label = _extract_label(item)
        if label:
            passed_set.add(label)
            status[label] = "pass"
    failure_set = set()
    for item in failures or []:
        label = _extract_label(item)
        if label:
            failure_set.add(label)
            status[label] = "fail"
    error_set = set()
    for item in errors or []:
        label = _extract_label(item)
        if label:
            error_set.add(label)
            status[label] = "error"
    clean_failures = [label for label in failure_set if label not in error_set]
    return status, passed_set, clean_failures, error_set


def _discover_test_methods_with_status(tree, selected_test_files=None, pass_env=()):
    """Discover via unittest.defaultTestLoader.discover in a subprocess.

    Returns (methods, ok, errors). ok is False -- and methods is [] -- on
    ANY discovery failure, _FailedTest, out-of-tree defining module,
    non-reconstructible/custom test, or pytest-style omission. Callers
    must treat ok=False as an inconclusive inventory, never as an empty
    or partial-but-usable one.
    """
    root = Path(tree)
    selected = None
    if selected_test_files:
        selected = {name for name in selected_test_files
                    if isinstance(name, str) and _is_test(name)}
        if not selected:
            return [], True, []
    try:
        env = build_scrubbed_env(
            root, pass_env=pass_env,
            extra_env={"PYTHONPATH": str(root.resolve())})
        with subprocess.Popen(
                [sys.executable, "-c", _DISCOVER_SCRIPT],
                cwd=str(root), env=env, start_new_session=True,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
            try:
                stdout, stderr = proc.communicate(timeout=120)
            except subprocess.TimeoutExpired as exc:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                stdout, stderr = proc.communicate()
                exc.output = stdout
                exc.stderr = stderr
                raise
    except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
        return [], False, [f"discovery subprocess failed: {exc!r}"]
    if type(proc.returncode) is not int or proc.returncode != 0:
        return [], False, [f"discovery subprocess exit: {proc.returncode!r}"]
    raw = stdout or ""
    if not raw.strip():
        return [], False, ["discovery produced no result"]
    try:
        parsed = json.loads(raw.strip().split("\n")[-1])
    except (ValueError, TypeError) as exc:
        return [], False, [f"discovery output malformed: {exc!r}"]
    if not isinstance(parsed, dict):
        return [], False, ["discovery output is not a JSON object"]
    errors = parsed.get("errors")
    errors = [str(item) for item in errors] if isinstance(errors, list) else []
    if parsed.get("ok") is not True:
        if not errors:
            errors = ["discovery reported ok != true"]
        return [], False, errors
    methods = []
    raw_methods = parsed.get("methods")
    if isinstance(raw_methods, list):
        for item in raw_methods:
            if (isinstance(item, (list, tuple)) and len(item) == 2
                    and isinstance(item[0], str) and isinstance(item[1], str)):
                if selected is not None and item[0] not in selected:
                    continue
                if item[0].startswith(".sov-qa/"):
                    continue
                methods.append((item[0], item[1]))
    return sorted(set(methods)), True, errors


def _discover_test_methods(tree, selected_test_files=None):
    """Backward-compatible wrapper returning [] whenever not ok."""
    methods, ok, _errors = _discover_test_methods_with_status(
        tree, selected_test_files)
    return methods if ok else []


def _check_no_external_symlinks(base, resolved_base):
    for dirpath, dirnames, filenames in os.walk(base):
        for name in list(dirnames) + list(filenames):
            entry = Path(dirpath) / name
            if entry.is_symlink():
                try:
                    target = entry.resolve()
                except (OSError, RuntimeError):
                    raise ValueError("unsafe_symlink_path") from None
                if not target.is_relative_to(resolved_base):
                    raise ValueError("external_symlink_rejected")


@contextlib.contextmanager
def _disposable_tree(src_tree):
    src = Path(src_tree)
    resolved_src = src.resolve()
    # Reject external symlinks in the source before any copy.
    _check_no_external_symlinks(src, resolved_src)
    tmp_root = tempfile.mkdtemp(prefix="sov-qa-mutate-")
    dst = Path(tmp_root) / "tree"
    try:
        shutil.copytree(
            src, dst, symlinks=True,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"))
        # Copied symlinks must stay inside the disposable copy.
        resolved_dst = dst.resolve()
        for dirpath, dirnames, filenames in os.walk(dst):
            for name in list(dirnames) + list(filenames):
                entry = Path(dirpath) / name
                if entry.is_symlink():
                    try:
                        target = entry.resolve()
                    except (OSError, RuntimeError):
                        raise ValueError("unsafe_symlink_path") from None
                    if not target.is_relative_to(resolved_dst):
                        raise ValueError("external_symlink_rejected")
    except BaseException:
        shutil.rmtree(tmp_root, ignore_errors=False)
        raise
    try:
        yield dst
    finally:
        shutil.rmtree(tmp_root, ignore_errors=False)


@contextlib.contextmanager
def _rooted_env(tree):
    resolved = str(Path(tree).resolve())
    old_path = os.environ.get("PYTHONPATH")
    old_bbc = os.environ.get("PYTHONDONTWRITEBYTECODE")
    os.environ["PYTHONPATH"] = resolved
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        yield
    finally:
        if old_path is None:
            os.environ.pop("PYTHONPATH", None)
        else:
            os.environ["PYTHONPATH"] = old_path
        if old_bbc is None:
            os.environ.pop("PYTHONDONTWRITEBYTECODE", None)
        else:
            os.environ["PYTHONDONTWRITEBYTECODE"] = old_bbc


@contextlib.contextmanager
def _result_env(result_path, nonce):
    old_path = os.environ.get(_RESULT_PATH_ENV)
    old_nonce = os.environ.get(_RESULT_NONCE_ENV)
    os.environ[_RESULT_PATH_ENV] = str(result_path)
    os.environ[_RESULT_NONCE_ENV] = nonce
    try:
        yield
    finally:
        if old_path is None:
            os.environ.pop(_RESULT_PATH_ENV, None)
        else:
            os.environ[_RESULT_PATH_ENV] = old_path
        if old_nonce is None:
            os.environ.pop(_RESULT_NONCE_ENV, None)
        else:
            os.environ[_RESULT_NONCE_ENV] = old_nonce


def _augmented_pass_env(pass_env):
    env = list(pass_env or [])
    for name in ("PYTHONPATH", "PYTHONDONTWRITEBYTECODE",
                 _RESULT_PATH_ENV, _RESULT_NONCE_ENV):
        if name not in env:
            env.append(name)
    return env


def _is_exact_zero_returncode(proc):
    returncode = getattr(proc, "returncode", None)
    return type(returncode) is int and returncode == 0


def _execute_methods(tree, methods, mutated_rels, timeout_s, pass_env,
                     run_fn, inspect_fn):
    """Return (status_dict, violation_bool).

    With run_fn, only the structured runner is trusted: the result path is
    passed via the environment with a per-run nonce verified by the parent,
    and a missing/malformed/forged result never falls back to inspect_fn.
    The runner pops both env vars and clears sys.argv[1:] before importing
    any test module, and its audit hook blocks test access to the private
    result path, so a test cannot learn the path or nonce, forge a payload,
    or use os._exit(0) to manufacture credit: a truncated/empty/missing
    payload yields ({}, False) here. inspect_fn is used only when run_fn
    is None (injected test doubles). Result-file cleanup failures are
    terminal (raise RuntimeError).
    """
    methods = [tuple(m) for m in methods]
    labels = _labels(methods)
    aug_env = _augmented_pass_env(pass_env)
    if run_fn is not None and methods:
        nonce = secrets.token_hex(32)
        result_fd, result_name = tempfile.mkstemp(prefix="sov-qa-runner-", suffix=".json")
        os.close(result_fd)
        result_path = Path(result_name)
        tmp_sibling = result_path.with_suffix(result_path.suffix + ".tmp")
        try:
            result_path.unlink(missing_ok=True)
            with _rooted_env(tree), _result_env(result_path, nonce):
                proc = run_fn(
                    [sys.executable, "-c", _RUNNER_SCRIPT,
                     json.dumps(methods), json.dumps(list(mutated_rels or []))],
                    tree, timeout_s, aug_env)
            if not _is_exact_zero_returncode(proc):
                raise RuntimeError("structured_runner_failed")
            if not result_path.is_file():
                # Missing result: fail closed, never the unguarded inspector.
                return {}, False
            try:
                payload = json.loads(result_path.read_text(encoding="utf-8"))
            except (ValueError, TypeError, UnicodeDecodeError):
                return {}, False
            if not isinstance(payload, dict) or not isinstance(payload.get("results"), dict):
                return {}, False
            payload_nonce = payload.get("nonce")
            if not isinstance(payload_nonce, str) or not hmac.compare_digest(payload_nonce, nonce):
                # Forged result (e.g. written via a guessed path): no credit.
                return {}, False
            status = {}
            for label in labels:
                if label in payload["results"]:
                    status[label] = payload["results"][label]
            violation = bool(payload.get("source_introspection_violation")) or _has_violation([], payload.get("violation"))
            return status, violation
        finally:
            # Cleanup failures are terminal, never swallowed; also remove
            # any runner .tmp sibling.
            cleanup_error = None
            for candidate in (result_path, tmp_sibling):
                try:
                    candidate.unlink(missing_ok=True)
                except OSError as exc:
                    cleanup_error = exc
            if cleanup_error is not None:
                raise RuntimeError("result_cleanup_failed") from cleanup_error
    if inspect_fn is None:
        return {}, False
    with _rooted_env(tree):
        passed, failures, errors = inspect_fn(methods, [], tree, timeout_s, aug_env)
    status, _passed_set, _clean, _err = _status_from_inspect(passed, failures, errors, methods)
    violation = _has_violation(errors)
    return status, violation


def verify_tests_only_strengthening(base_tree, head_tree, new_methods, existing_methods,
                                    base_overlay_files, inspect_fn, run_fn, safe_file_fn,
                                    copy_file_fn, timeout_s, pass_env, max_mutants=60,
                                    test_cmd=None, selected_test_files=None):
    _ = base_overlay_files, copy_file_fn
    new_methods = [tuple(item) for item in (new_methods or [])]
    existing_methods = [tuple(item) for item in (existing_methods or [])]
    killed_mutants = mutants_tested = crashed_mutants = 0
    violated_any = False

    def failure(reason):
        return False, dict(ok=False, stage="tests_only_no_new_mutant_killed",
                           reason=reason, killed_mutants=killed_mutants,
                           mutants_tested=mutants_tested,
                           crashed_mutants=crashed_mutants, head_exit_code=0)

    if not new_methods and not existing_methods:
        return failure("tests_only_no_new_mutant_killed: "
                       "no new or changed test methods were found")
    target_methods = list(dict.fromkeys([*new_methods, *existing_methods]))

    # --- Trace on HEAD; require exact int returncode == 0. ---
    traced = {}
    try:
        with _rooted_env(head_tree):
            result = run_fn([sys.executable, "-c", _TRACE_SCRIPT,
                             json.dumps(target_methods)], head_tree, timeout_s,
                            _augmented_pass_env(pass_env))
        if not _is_exact_zero_returncode(result):
            return failure("tests_only_no_new_mutant_killed: "
                           "coverage trace failed on HEAD")
        raw = result.stdout
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8", errors="replace")
        if not isinstance(raw, str) or not raw.strip():
            return failure("tests_only_no_new_mutant_killed: "
                           "coverage trace produced no result on HEAD")
        parsed = json.loads(raw.strip().split("\n")[-1])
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

    # --- Verified BASE inventory (B1) via loader discovery in clean BASE. ---
    clean_base_passing_ids = None
    base_inventory_inconclusive = False
    discovered_base_methods = []
    if new_methods and test_cmd:
        try:
            with _disposable_tree(base_tree) as clean_base:
                discovered_base_methods, _discovery_ok, _discovery_errors = (
                    _discover_test_methods_with_status(clean_base, pass_env=pass_env))
                if not _discovery_ok:
                    # Any discovery exception, _FailedTest, out-of-tree
                    # module, non-reconstructible test or pytest omission:
                    # the partial inventory is never accepted.
                    base_inventory_inconclusive = True
                    discovered_base_methods = []
                has_files = _base_has_any_test_files(clean_base)
                if not discovered_base_methods:
                    if has_files:
                        base_inventory_inconclusive = True
                        clean_base_passing_ids = set()
                    else:
                        clean_base_passing_ids = set()
                else:
                    status, violation = _execute_methods(
                        clean_base, discovered_base_methods, [], timeout_s,
                        pass_env, run_fn, inspect_fn)
                    if violation:
                        violated_any = True
                        base_inventory_inconclusive = True
                    expected = set(_labels(discovered_base_methods))
                    # ANY fail/error/skip (or missing result) makes the
                    # inventory inconclusive; never fall into the verified
                    # empty-inventory branch when discovered tests existed
                    # and did not all pass.
                    if set(status) != expected or any(v != "pass" for v in status.values()):
                        base_inventory_inconclusive = True
                    clean_base_passing_ids = {label for label, v in status.items() if v == "pass"}
                    try:
                        with _rooted_env(clean_base):
                            clean_proc = run_fn(test_cmd, clean_base, timeout_s,
                                                _augmented_pass_env(pass_env))
                        if not _is_exact_zero_returncode(clean_proc):
                            base_inventory_inconclusive = True
                    except (subprocess.TimeoutExpired, RuntimeError, OSError, ValueError, TypeError, AttributeError):
                        base_inventory_inconclusive = True
        except (subprocess.TimeoutExpired, RuntimeError, ValueError, OSError, TypeError, AttributeError):
            base_inventory_inconclusive = True
            clean_base_passing_ids = set()

    # A violation found during inventory can never be overridden later.
    if violated_any:
        return failure("source_introspection_violation: "
                       "changed tests inspected mutated source; no mutation credit given")

    need_new = bool(new_methods)
    need_existing = bool(existing_methods)

    for rel, kind, lineno, col_offset, code in mutants:
        if not need_new and not need_existing:
            break
        if violated_any:
            return failure("source_introspection_violation: "
                           "changed tests inspected mutated source; no mutation credit given")
        mutants_tested += 1
        mutated_bytes = code if isinstance(code, bytes) else code.encode("utf-8")
        killed_this = False
        try:
            if need_new:
                head_status = {}
                head_violation = False
                # Disposable setup/cleanup failures propagate to the outer
                # handler and are terminal (never crashed_mutants).
                with _disposable_tree(head_tree) as mut_head:
                    target = safe_file_fn(mut_head, rel)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(mutated_bytes)
                    _clear_pyc_safely(mut_head, rel, safe_file_fn)
                    try:
                        head_status, head_violation = _execute_methods(
                            mut_head, new_methods, [rel], timeout_s, pass_env, run_fn, inspect_fn)
                    except subprocess.TimeoutExpired:
                        head_status = {label: 'timeout' for label in _labels(new_methods)}
                if head_violation:
                    violated_any = True
                    return failure("source_introspection_violation: "
                                   "changed tests inspected mutated source; no mutation credit given")
                expected_new = set(_labels(new_methods))
                if expected_new and set(head_status) >= expected_new and any(head_status.get(l) in ('fail', 'timeout') for l in expected_new):
                    if test_cmd:
                        if base_inventory_inconclusive:
                            return failure("base_suite_inconclusive: "
                                           "clean BASE test inventory could not be verified")
                        with _disposable_tree(base_tree) as mut_base:
                            base_target_path = safe_file_fn(mut_base, rel)
                            base_mutated = None
                            span_matches = False
                            if base_target_path.is_file():
                                base_source = base_target_path.read_bytes()
                                base_mutated = _mutate(base_source, kind, lineno, col_offset)
                                span_matches = base_mutated is not None
                            if not span_matches:
                                # B2: span mismatch/missing on BASE -- skip
                                # this mutant without credit; NEVER write
                                # HEAD product bytes into BASE.
                                pass
                            else:
                                base_target_path.parent.mkdir(parents=True, exist_ok=True)
                                base_target_path.write_bytes(base_mutated)
                                _clear_pyc_safely(mut_base, rel, safe_file_fn)
                                if clean_base_passing_ids:
                                    inv_methods = [m for m in discovered_base_methods if _label(*m) in clean_base_passing_ids]
                                    try:
                                        base_status, base_violation = _execute_methods(
                                            mut_base, inv_methods, [rel], timeout_s, pass_env, run_fn, inspect_fn)
                                    except subprocess.TimeoutExpired:
                                        # BASE also fails to finish: no strengthening credit.
                                        continue
                                    if base_violation:
                                        violated_any = True
                                        return failure("source_introspection_violation: "
                                                       "changed tests inspected mutated source; no mutation credit given")
                                    elif set(base_status) != set(clean_base_passing_ids) or any(v in ("error", "skip") for v in base_status.values()):
                                        return failure("base_suite_inconclusive: "
                                                       "mutated BASE run missing, skipped, or errored a verified BASE test")
                                    elif all(v == "pass" for v in base_status.values()):
                                        need_new = False
                                        killed_this = True
                                    elif any(v == "fail" for v in base_status.values()):
                                        pass
                                    else:
                                        return failure("base_suite_inconclusive: "
                                                       "mutated BASE run was inconclusive")
                                else:
                                    with _rooted_env(mut_base):
                                        try:
                                            base_proc = run_fn(test_cmd, mut_base, timeout_s, _augmented_pass_env(pass_env))
                                        except subprocess.TimeoutExpired:
                                            continue
                                    if _is_exact_zero_returncode(base_proc):
                                        need_new = False
                                        killed_this = True
                                    elif type(getattr(base_proc, "returncode", None)) is not int:
                                        return failure("base_suite_inconclusive: "
                                                       "mutated BASE test command failed")
                elif head_status and not any(v == "fail" for v in head_status.values()) and any(v == "error" for v in head_status.values()):
                    crashed_mutants += 1

            if need_existing and not killed_this:
                head_status = {}
                head_violation = False
                base_status = {}
                base_violation = False
                base_mutated_bytes = None
                span_matches = False
                with _disposable_tree(base_tree) as probe_base:
                    probe_path = safe_file_fn(probe_base, rel)
                    if probe_path.is_file():
                        base_mutated_bytes = _mutate(probe_path.read_bytes(), kind, lineno, col_offset)
                        span_matches = base_mutated_bytes is not None
                if span_matches:
                    with _disposable_tree(head_tree) as mut_head:
                        target = safe_file_fn(mut_head, rel)
                        target.parent.mkdir(parents=True, exist_ok=True)
                        target.write_bytes(mutated_bytes)
                        _clear_pyc_safely(mut_head, rel, safe_file_fn)
                        try:
                            head_status, head_violation = _execute_methods(
                                mut_head, existing_methods, [rel], timeout_s, pass_env, run_fn, inspect_fn)
                        except subprocess.TimeoutExpired:
                            head_status = {label: 'timeout' for label in _labels(existing_methods)}
                    with _disposable_tree(base_tree) as mut_base:
                        target = safe_file_fn(mut_base, rel)
                        target.parent.mkdir(parents=True, exist_ok=True)
                        target.write_bytes(base_mutated_bytes)
                        _clear_pyc_safely(mut_base, rel, safe_file_fn)
                        try:
                            base_status, base_violation = _execute_methods(
                                mut_base, existing_methods, [rel], timeout_s, pass_env, run_fn, inspect_fn)
                        except subprocess.TimeoutExpired:
                            # A timeout on both versions does not establish improvement.
                            continue
                if head_violation or base_violation:
                    violated_any = True
                    return failure("source_introspection_violation: "
                                   "changed tests inspected mutated source; no mutation credit given")
                elif span_matches and head_status and base_status:
                    expected_existing = set(_labels(existing_methods))
                    if set(head_status) != expected_existing or set(base_status) != expected_existing:
                        return failure("base_suite_inconclusive: "
                                       "changed-test BASE/HEAD run missing a test result")
                    if any(v in ("error", "skip") for v in base_status.values()):
                        return failure("base_suite_inconclusive: "
                                       "changed-test BASE run skipped or errored")
                    if any(v == "error" for v in head_status.values()):
                        crashed_mutants += 1
                    if any(head_status.get(label) in ('fail', 'timeout') and base_status.get(label) == "pass"
                           for label in expected_existing):
                        need_existing = False
                        killed_this = True
        except (subprocess.TimeoutExpired, RuntimeError, ValueError, OSError, TypeError, AttributeError) as exc:
            return failure(f"mutation_setup_failed: {exc}")
        if killed_this:
            killed_mutants += 1

    # violated_any is checked BEFORE any approval is granted.
    if violated_any:
        return failure("source_introspection_violation: "
                       "changed tests inspected mutated source; no mutation credit given")
    if not need_new and not need_existing:
        return True, dict(ok=True, stage="tests_only_strengthening_verified",
                          killed_mutants=killed_mutants,
                          mutants_tested=mutants_tested,
                          crashed_mutants=crashed_mutants, head_exit_code=0)
    if base_inventory_inconclusive and need_new and test_cmd:
        return failure("base_suite_inconclusive: "
                       "clean BASE test inventory could not be verified")
    return failure("tests_only_no_new_mutant_killed: "
                   "changed tests did not kill a new product mutant")
