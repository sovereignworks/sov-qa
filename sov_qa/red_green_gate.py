import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
from pathlib import Path, PurePosixPath

from ._red_green_diff import (
    _is_test, APPROVED_BEHAVIOUR_CHANGES_FILE, affected_existing_methods, base_affected_methods, diff_test_methods,
    load_repo_behaviour_approvals,
)
from ._mutate_strengthen import verify_tests_only_strengthening
from ._env_scrub import BLOCKED_ENV_PARTS, build_scrubbed_env

_TAIL = 12000


def _git(repo, *args):
    try:
        return subprocess.run(
            ['git', '-C', str(repo), '-c', 'core.hooksPath=/dev/null', *args],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout
    except subprocess.CalledProcessError as exc:
        detail = exc.stderr.decode('utf-8', errors='replace').strip()
        raise RuntimeError(f"git {' '.join(args)} failed: {detail or exc}") from exc
    except OSError as exc:
        raise RuntimeError(f"git {' '.join(args)} failed: {exc}") from exc


def _names(data):
    return [os.fsdecode(name) for name in data.split(b'\0') if name]


def _relative(name):
    path = PurePosixPath(name)
    if (not name or path.is_absolute() or '..' in path.parts or '\\' in name
            or '.git' in path.parts or path.as_posix() != name):
        raise ValueError(f'Unsafe repository path: {name!r}')
    return path


def _safe_file(root, name):
    relative = _relative(name)
    current = root
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            raise ValueError(f'Symlink is unsupported in isolated tree: {name!r}')
    if not current.resolve().is_relative_to(root.resolve()):
        raise ValueError(f'Path escapes isolated tree: {name!r}')
    return current


def _copy_file(source, destination, name):
    src = _safe_file(source, name)
    dst = _safe_file(destination, name)
    if not src.is_file():
        raise ValueError(f'Repository file is unavailable: {name!r}')
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)


def _archive(repo, revision, destination):
    """Compatibility helper: construct a checkout, never a Git archive."""
    _git(repo, 'clone', '--quiet', '--no-hardlinks', str(repo), str(destination))
    _git(destination, 'checkout', '--quiet', '--detach', revision)
    metadata = destination / '.git'
    if metadata.is_symlink() or metadata.resolve().parent != destination.resolve():
        raise ValueError('Unsafe clone metadata path.')
    if not destination.resolve().is_relative_to(Path(tempfile.gettempdir()).resolve()):
        raise ValueError('Clone cleanup must stay inside the temporary directory.')
    # The clone was created above; metadata is verified to be inside it.
    shutil.rmtree(metadata)
    for name in _names(_git(repo, 'ls-tree', '-rz', '--name-only', revision)):
        _safe_file(destination, name)


def _changed_test_methods(base_tree, head_tree, selected_test_files):
    """Return only new test methods requiring individual base-red inspection."""
    return diff_test_methods(base_tree, head_tree, selected_test_files, _safe_file)[0]


_INSPECT = r'''
import importlib.util
import json
import pathlib
import re
import sys
import traceback
import unittest

_MISSING_API_ERRORS = (TypeError, AttributeError, ImportError, ModuleNotFoundError, NameError)

methods, new_modules, empty_new_modules, allow_missing_api, added_api_spec = json.loads(sys.argv[1])
_dumps = json.dumps
_os_open = os.open
_os_write = os.write
_os_close = os.close
_O_WRONLY = os.O_WRONLY
_O_TRUNC = os.O_TRUNC
_O_CREAT = os.O_CREAT
report = {'passed': [], 'failures': [], 'errors': []}
modules = {}
sys.path.insert(0, str(pathlib.Path.cwd()))

def _exc_matches_added_api(exc, added_api_spec):
    if not added_api_spec or len(added_api_spec) != 3:
        return False
    added_symbols, added_params, sig_changed_callables = added_api_spec
    sym_set, param_set, call_set = set(added_symbols), set(added_params), set(sig_changed_callables)
    if isinstance(exc, (NameError, AttributeError, ModuleNotFoundError)):
        exc_name = getattr(exc, 'name', None)
        return isinstance(exc_name, str) and exc_name in sym_set
    if isinstance(exc, ImportError):
        exc_name = getattr(exc, 'name', None)
        match = re.search(r"cannot import name ['\"]([^'\"]+)['\"]", str(exc))
        if match:
            return match.group(1) in sym_set
        return isinstance(exc_name, str) and exc_name in sym_set
    if isinstance(exc, TypeError):
        msg = str(exc)
        keyword = re.search(r"unexpected keyword argument ['\"]([^'\"]+)['\"]", msg)
        if keyword:
            return keyword.group(1) in param_set
        callable_name = re.search(
            r"(?<![A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_]*)\(\) "
            r"(?:got an unexpected keyword argument|takes .* positional argument|missing \d+ required)",
            msg,
        )
        if callable_name:
            return callable_name.group(1) in call_set
    return False

def error(label, info):
    exc = info[1]
    missing = getattr(exc, 'name', None)
    is_new_module_import = (
        isinstance(exc, (ImportError, ModuleNotFoundError)) and bool(new_modules)
        and any(
            missing == name or repr(name) in str(exc) or ('"' + name + '"') in str(exc)
            for name in new_modules))
    is_dummy_module_import = (
        isinstance(exc, (ImportError, ModuleNotFoundError)) and bool(empty_new_modules)
        and any(
            missing == name or repr(name) in str(exc) or ('"' + name + '"') in str(exc)
            for name in empty_new_modules))
    is_missing_api_error = (
        bool(allow_missing_api) and isinstance(exc, _MISSING_API_ERRORS)
        and not is_dummy_module_import
        and _exc_matches_added_api(exc, added_api_spec))
    report['errors'].append({
        'test': label,
        'is_new_module_import': bool(is_new_module_import),
        'is_missing_api_error': bool(is_missing_api_error),
        'tail': ''.join(traceback.format_exception(*info))[-12000:]})

for filename, qualname in methods:
    label = filename + '::' + qualname
    class Result(unittest.TestResult):
        def addSuccess(self, test):
            super().addSuccess(test)
            if not self.skipped:
                report['passed'].append(label)
        def addFailure(self, test, info):
            super().addFailure(test, info)
            if not self.skipped:
                report['failures'].append(label)
        def addError(self, test, info):
            super().addError(test, info)
            error(label, info)
        def addSkip(self, test, reason):
            super().addSkip(test, reason)
            for key in ('passed', 'failures'):
                report[key][:] = [item for item in report[key] if item != label]
            report['errors'].append({
                'test': label, 'is_new_module_import': False, 'is_missing_api_error': False,
                'tail': 'Test was skipped (not an assertion failure): ' + str(reason)})
        def addSubTest(self, test, subtest, info):
            super().addSubTest(test, subtest, info)
            if info is not None:
                if issubclass(info[0], test.failureException):
                    if not self.skipped:
                        report['failures'].append(label)
                else:
                    error(label, info)
    start = sum(map(len, report.values()))
    try:
        if filename not in modules:
            name = '.'.join(pathlib.PurePosixPath(filename).with_suffix('').parts)
            spec = importlib.util.spec_from_file_location(name, filename)
            module = importlib.util.module_from_spec(spec)
            sys.modules[name] = module
            spec.loader.exec_module(module)
            modules[filename] = module
        loader = unittest.TestLoader()
        suite = loader.loadTestsFromName(qualname, modules[filename])
        suite.run(Result())
    except BaseException:
        error(label, sys.exc_info())
    if sum(map(len, report.values())) == start:
        report['errors'].append({
            'test': label, 'is_new_module_import': False, 'is_missing_api_error': False,
            'tail': 'Test did not produce an assertion failure (skipped or not executed).'})
_payload = _dumps(report).encode('utf-8')
_fd = _os_open(_sov_qa_inspect_out, _O_WRONLY | _O_TRUNC | _O_CREAT, 0o600)
try:
    while _payload:
        _written = _os_write(_fd, _payload)
        if _written <= 0:
            raise RuntimeError('Cannot write inspection verdict.')
        _payload = _payload[_written:]
finally:
    _os_close(_fd)
'''


def _output(raw):
    if isinstance(raw, bytes):
        raw = raw.decode('utf-8', errors='replace')
    return (raw or '')[-_TAIL:]


def _validate_pass_env(pass_env):
    for name in pass_env:
        if (not isinstance(name, str) or not name or not name.isidentifier()
                or name.upper().startswith('PYTHON')
                or any(part in name.upper() for part in BLOCKED_ENV_PARTS)):
            raise ValueError(f'Refused --pass-env variable name: {name!r}')


def _validate_existing_approvals(labels):
    for label in labels:
        if (not isinstance(label, str) or label.count('::') != 1
                or any(char in label for char in '*?[]')
                or any(not part.strip() for part in label.split('::'))
                or label != label.strip()):
            raise ValueError(f'Invalid --allow-existing-test-change label: {label!r}')
        filename, qualname = label.split('::')
        _relative(filename)
        if not _is_test(filename) or not all(part.isidentifier() for part in qualname.split('.')):
            raise ValueError(f'Invalid --allow-existing-test-change label: {label!r}')


def _run(command, tree, timeout_s, pass_env=(), *, extra_env=None):
    # Trusted commands require external filesystem and network isolation.
    env = build_scrubbed_env(tree, pass_env=pass_env)
    if extra_env:
        env.update(extra_env)
    try:
        with subprocess.Popen(command, cwd=tree, env=env, start_new_session=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as proc:
            try:
                output, _ = proc.communicate(timeout=timeout_s)
            except subprocess.TimeoutExpired as exc:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                output, _ = proc.communicate()
                exc.output = output
                raise
            return subprocess.CompletedProcess(command, proc.returncode, output)
    except OSError as exc:
        raise RuntimeError(f'Cannot execute test command: {exc}') from exc


def _added_api_symbols(
    base: Path, head: Path, changed: list[str], new_modules: list[str],
) -> tuple[list[str], list[str], list[str]]:
    import ast

    def definitions(path):
        symbols = set()
        callables = set()
        signatures = {}
        try:
            tree = ast.parse(path.read_bytes(), filename=str(path))
        except (OSError, SyntaxError, UnicodeError):
            return symbols, callables, signatures

        def collect(node, scope=(), enclosing_class=None):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                scope = (*scope, node.name)
                symbols.add(node.name)
                callables.add(scope)
                if isinstance(node, ast.ClassDef):
                    enclosing_class = node.name
                else:
                    args = node.args
                    params = [arg.arg for arg in (
                        *args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg,
                    ) if arg is not None]
                    signatures[scope] = (set(params), len(params), enclosing_class)
                    enclosing_class = None
            if isinstance(node, (ast.Module, ast.ClassDef)):
                for statement in node.body:
                    if isinstance(statement, ast.Assign):
                        targets = statement.targets
                    elif isinstance(statement, ast.AnnAssign):
                        targets = [statement.target]
                    else:
                        continue
                    for target in targets:
                        if isinstance(target, ast.Name):
                            symbols.add(target.id)
                        elif isinstance(target, ast.Attribute):
                            symbols.add(target.attr)
            for child in ast.iter_child_nodes(node):
                collect(child, scope, enclosing_class)

        collect(tree)
        return symbols, callables, signatures

    symbols = set(new_modules)
    symbols.update(module.rsplit('.', 1)[-1] for module in new_modules)
    params = set()
    changed_callables = set()
    for name in changed:
        if not name.endswith('.py') or _is_test(name):
            continue
        head_symbols, head_callables, head_signatures = definitions(_safe_file(head, name))
        base_symbols, base_callables, base_signatures = definitions(_safe_file(base, name))
        symbols.update(head_symbols - base_symbols)
        changed_callables.update(key[-1] for key in head_callables - base_callables)
        for key in head_signatures.keys() & base_signatures.keys():
            head_params, head_count, enclosing_class = head_signatures[key]
            base_params, base_count, _ = base_signatures[key]
            new_params = head_params - base_params
            if new_params or head_count != base_count:
                params.update(new_params)
                callable_name = key[-1]
                changed_callables.add(callable_name)
                if enclosing_class and callable_name in ('__init__', '__new__'):
                    changed_callables.add(enclosing_class)

    return (
        sorted(symbol for symbol in symbols if all(part.isidentifier() for part in symbol.split('.'))),
        sorted(param for param in params if param.isidentifier()),
        sorted(name for name in changed_callables if name.isidentifier()),
    )


def _inspect(methods, new_modules, tree, timeout_s, pass_env, empty_new_modules=(),
             *, allow_missing_api=True, added_api_spec=None):
    # Remove the private channel from the environment before importing tests.
    script = ("import os\n"
              "_sov_qa_inspect_out = os.environ.pop('SOV_QA_INSPECT_OUT')\n"
              + _INSPECT)
    with tempfile.TemporaryDirectory(prefix='sov-qa-inspect-') as directory:
        output = Path(directory) / 'verdict.json'
        inspection = _run(
            [sys.executable, '-c', script,
             json.dumps([methods, new_modules, empty_new_modules, allow_missing_api, added_api_spec])],
            tree, timeout_s, pass_env=pass_env,
            extra_env={'SOV_QA_INSPECT_OUT': str(output)})
        try:
            result = json.loads(output.read_text(encoding='utf-8'))
        except (OSError, UnicodeError, ValueError) as exc:
            raise ValueError('Missing or invalid inspection verdict.') from exc
    if inspection.returncode or not isinstance(result, dict):
        raise ValueError('Inspection did not complete successfully.')
    passed, failures, errors = (result[key] for key in ('passed', 'failures', 'errors'))
    if not all(isinstance(value, list) for value in (passed, failures, errors)):
        raise ValueError('Invalid inspection result.')
    if (not all(isinstance(item, str) for item in passed + failures)
            or not all(isinstance(item, dict)
                       and isinstance(item.get('test'), str)
                       and isinstance(item.get('is_new_module_import'), bool)
                       and isinstance(item.get('is_missing_api_error'), bool)
                       and isinstance(item.get('tail'), str) for item in errors)):
        raise ValueError('Invalid inspection entries.')
    labels = {f'{path}::{name}' for path, name in methods}
    accounted = set(passed + failures) | {item['test'] for item in errors}
    if accounted != labels:
        raise ValueError('Inspection did not account for every requested test.')
    return passed, failures, errors


def _has_executable_code(path: Path) -> bool:
    import ast

    def trivial(statement):
        return isinstance(statement, ast.Pass) or (
            isinstance(statement, ast.Expr)
            and isinstance(statement.value, ast.Constant)
            and (statement.value.value is Ellipsis
                 or isinstance(statement.value.value, str)))

    try:
        tree = ast.parse(path.read_bytes(), filename=str(path))
    except (OSError, SyntaxError, UnicodeError):
        return False
    return any(
        isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        and any(not trivial(statement) for statement in node.body)
        for node in ast.walk(tree))


def _behaviour_changes(methods, tree, timeout_s, pass_env):
    labels = {f'{path}::{name}' for path, name in methods}
    try:
        passed, failures, errors = _inspect(methods, [], tree, timeout_s, pass_env)
        rejected = (labels - set(passed)) | set(failures) | {item['test'] for item in errors}
        tails = {item['test']: item['tail'] for item in errors}
        return [dict(test=label, tail=tails.get(label, 'BASE test failed or did not pass on HEAD.'))
                for label in sorted(rejected)]
    except (subprocess.TimeoutExpired, RuntimeError, ValueError,
            IndexError, KeyError, TypeError) as exc:
        return [dict(test=label, tail=f'BASE-test inspection on HEAD failed: {exc}')
                for label in sorted(labels)]


def run_red_green_gate(
    repo_root: Path,
    base_ref: str,
    test_cmd: list[str],
    *,
    test_files: list[str] | None = None,
    allow_dirty: bool = False,
    timeout_s: int = 120,
    pass_env: tuple[str, ...] = (),
    allow_existing_test_changes: tuple[str, ...] = (),
) -> dict:
    """Run trusted commands in copies; this is not an OS sandbox."""
    _validate_pass_env(pass_env)
    repo = Path(repo_root).resolve()
    if not test_cmd or not all(isinstance(arg, str) and arg for arg in test_cmd):
        raise ValueError('test_cmd must be a nonempty argument list.')
    if timeout_s <= 0:
        raise ValueError('timeout_s must be positive.')
    if not base_ref or base_ref.startswith('-'):
        raise ValueError('base_ref must be a nonempty Git revision, not an option.')
    top = Path(os.fsdecode(_git(repo, 'rev-parse', '--show-toplevel')).strip()).resolve()
    if repo != top:
        raise ValueError('repo_root must be the repository root.')
    if not allow_dirty and _git(repo, 'status', '--porcelain'):
        raise ValueError('Repository has uncommitted changes; pass allow_dirty=True to run.')
    revision = _git(repo, 'rev-parse', '--verify', base_ref + '^{commit}').decode('ascii').strip()
    file_approvals = load_repo_behaviour_approvals(repo, revision)
    combined_approvals = tuple(dict.fromkeys((*allow_existing_test_changes, *file_approvals)))
    _validate_existing_approvals(combined_approvals)
    changed = _names(_git(repo, 'diff', '--name-only', '-z', revision, '--'))
    untracked = (_names(_git(repo, 'ls-files', '-z', '--others', '--exclude-standard'))
                 if allow_dirty else [])
    changed.extend(name for name in untracked if _is_test(name))
    selected = sorted(set(test_files if test_files is not None else filter(_is_test, changed)))
    context = dict(base_ref=base_ref, test_files=selected)
    if not selected:
        return dict(ok=False, stage='no_changed_tests', **context,
                    reason='No changed test files found against base_ref.')
    for name in selected:
        _relative(name)
        if not _is_test(name):
            raise ValueError(f'Only Python test files may be overlaid: {name!r}')
        path = _safe_file(repo, name)
        if path.exists() and not path.is_file():
            raise ValueError(f'Selected test path is not a file: {name!r}')
    tracked = _names(_git(repo, 'ls-files', '-z'))
    try:
        with (
            tempfile.TemporaryDirectory(prefix='sov-qa-tree-') as head_directory,
            tempfile.TemporaryDirectory(prefix='sov-qa-tree-') as base_directory,
            tempfile.TemporaryDirectory(prefix='sov-qa-snapshot-') as snapshot_directory,
            tempfile.TemporaryDirectory(prefix='sov-qa-tree-') as behaviour_directory,
        ):
            head = Path(head_directory) / 'work'
            base = Path(base_directory) / 'work'
            snapshot = Path(snapshot_directory) / 'tests_snapshot'
            for folder in (head, base, snapshot):
                folder.mkdir()
            for name in sorted(set(tracked + untracked + (selected if allow_dirty else []))):
                source = _safe_file(repo, name)
                if source.exists():
                    _copy_file(repo, head, name)
            _archive(repo, revision, base)
            new_methods, existing, weakened, checks, base_overlay_files = diff_test_methods(
                base, head, selected, _safe_file, changed_files=changed)
            is_tests_only = bool(changed) and all(_is_test(n) for n in changed)
            existing_methods = [tuple(label.split("::", 1)) for label in existing]
            context.update(changed_existing_tests=existing,
                           base_behaviour_checks=[f'{path}::{name}' for path, name in checks])
            if weakened:
                return dict(ok=False, stage='existing_test_assertion_removed', **context,
                            weakened_tests=weakened,
                            reason='Existing tests were deleted, lost assertions, or gained suppression markers.')
            base_tests_on_head = Path(behaviour_directory) / 'work'
            if checks:
                shutil.copytree(head, base_tests_on_head)
                for name in base_overlay_files:
                    if _safe_file(base, name).is_file():
                        _copy_file(base, base_tests_on_head, name)
                    else:
                        _safe_file(base_tests_on_head, name).unlink(missing_ok=True)
            existing_to_verify = affected_existing_methods(base, head, selected, _safe_file)
            if existing_to_verify:
                labels = {f'{path}::{name}' for path, name in existing_to_verify}
                try:
                    passed, failures, errors = _inspect(
                        existing_to_verify, [], head, timeout_s, pass_env)
                    rejected = (labels - set(passed)) | set(failures)
                    rejected.update(item['test'] for item in errors)
                    reason = 'Existing tests must pass individually on HEAD without skips or errors.'
                except (subprocess.TimeoutExpired, RuntimeError, ValueError,
                        IndexError, KeyError, TypeError) as exc:
                    rejected = labels
                    reason = f'Existing-test inspection on HEAD failed: {exc}'
                if rejected:
                    return dict(ok=False, stage='existing_test_assertion_removed', **context,
                                weakened_tests=[dict(test=label, runtime_verification_failed=True)
                                                for label in sorted(rejected)], reason=reason)
            if checks:
                changes = _behaviour_changes(checks, base_tests_on_head, timeout_s, pass_env)
                approved = set(combined_approvals)
                context['approved_behaviour_changes'] = sorted(
                    item['test'] for item in changes if item['test'] in approved)
                rejected_changes = [item for item in changes if item['test'] not in approved]
                if rejected_changes:
                    return dict(ok=False, stage='existing_test_behaviour_changed', **context,
                                changed_behaviour_tests=rejected_changes,
                                reason='The BASE version of one or more existing tests failed against HEAD source. '
                                       'Pass --allow-existing-test-change FILE::TEST to explicitly approve '
                                       'an intentional behavior change.')
            for name in selected:
                if not _safe_file(head, name).is_file():
                    raise ValueError(f'Selected test file is missing or deleted: {name!r}')
                _copy_file(head, snapshot, name)
            try:
                green = _run(test_cmd, head, timeout_s, pass_env=pass_env)
            except subprocess.TimeoutExpired as exc:
                return dict(ok=False, stage='head_timeout', **context,
                            head_output=_output(exc.stdout), reason='HEAD tests timed out.')
            if green.returncode != 0:
                return dict(ok=False, stage='head_green_failed', **context,
                            head_exit_code=green.returncode, head_output=_output(green.stdout))
            if is_tests_only:
                ok, details = verify_tests_only_strengthening(
                    base, head, new_methods, existing_methods, base_overlay_files,
                    _inspect, _run, _safe_file, _copy_file, timeout_s, pass_env,
                    test_cmd=test_cmd, selected_test_files=selected)
                if ok:
                    return dict(ok=True, stage='tests_only_strengthening_verified', **context,
                                killed_mutants=details.get('killed_mutants', 0),
                                mutants_tested=details.get('mutants_tested', 0),
                                crashed_mutants=details.get('crashed_mutants', 0),
                                head_exit_code=0)
                return dict(ok=False, stage='tests_only_no_new_mutant_killed', **context,
                            reason=details.get('reason', 'tests_only_no_new_mutant_killed'),
                            mutants_tested=details.get('mutants_tested', 0),
                            crashed_mutants=details.get('crashed_mutants', 0),
                            head_exit_code=0)
            new_modules = []
            empty_new_modules = []
            for path in head.rglob('*.py'):
                name = path.relative_to(head).as_posix()
                if not _is_test(name) and not _safe_file(base, name).exists():
                    parts = list(PurePosixPath(name).with_suffix('').parts)
                    if parts[-1] == '__init__':
                        parts.pop()
                    if parts:
                        module_name = '.'.join(parts)
                        if _has_executable_code(head / name):
                            new_modules.append(module_name)
                        else:
                            empty_new_modules.append(module_name)
            def _module_exists(tree: Path, dotted: str) -> bool:
                rel = Path(*dotted.split('.'))
                return (
                    (tree / rel).with_suffix('.py').exists()
                    or (tree / rel / '__init__.py').exists()
                    or (tree / rel).is_dir()
                )

            has_executable_prod_change = bool(new_modules) or any(
                not _is_test(name)
                and (not name.endswith('.py') or _safe_file(base, name).exists()
                     or _has_executable_code(head / name))
                for name in changed)
            ancestors = {
                '.'.join(parts[:i])
                for mod in new_modules
                for parts in (mod.split('.'),)
                for i in range(1, len(parts))
                if not _module_exists(base, '.'.join(parts[:i]))
            }
            empty_new_modules = [
                mod for mod in empty_new_modules if mod not in new_modules and mod not in ancestors
            ]
            for name in selected:
                _copy_file(snapshot, base, name)
            try:
                red = _run(test_cmd, base, timeout_s, pass_env=pass_env)
            except subprocess.TimeoutExpired as exc:
                return dict(ok=False, stage='base_timeout', **context,
                            base_exit_code=-1, base_timed_out=True, head_exit_code=0,
                            base_output=_output(exc.stdout),
                            reason='Base tests timed out; no assertion failure was established.')
            if red.returncode == 0:
                return dict(ok=False, stage='base_not_red', **context,
                            base_exit_code=0, head_exit_code=0, base_output=_output(red.stdout),
                            reason='Tests passed on unfixed base_ref source; PR does not prove red-then-green.')
            details = dict(context, base_exit_code=red.returncode, head_exit_code=0,
                           base_output=_output(red.stdout))
            if new_methods:
                try:
                    modules = [*new_modules, *sorted(ancestors)]
                    added_symbols, added_params, sig_changed_callables = _added_api_symbols(
                        base, head, changed, new_modules)
                    added_api_spec = [added_symbols, added_params, sig_changed_callables]
                    passed, failures, errors = _inspect(
                        new_methods, modules, base, timeout_s, pass_env,
                        empty_new_modules=empty_new_modules,
                        allow_missing_api=has_executable_prod_change,
                        added_api_spec=added_api_spec)
                    labels = {f'{path}::{name}' for path, name in new_methods}
                except (subprocess.TimeoutExpired, RuntimeError, ValueError,
                        IndexError, KeyError, TypeError) as exc:
                    return dict(ok=False, stage='base_setup_error_not_assertion', **details,
                                errored_on_base=[dict(test='<inspection>', is_new_module_import=False,
                                                     is_missing_api_error=False, tail=str(exc))],
                                reason='One or more new tests errored in setup rather than failing on a security assertion.')
                rejected = [
                    item for item in errors
                    if not (item.get('is_new_module_import', False)
                            or item.get('is_missing_api_error', False))
                ]
                if rejected:
                    return dict(ok=False, stage='base_setup_error_not_assertion', **details,
                                errored_on_base=rejected, passed_on_base=passed,
                                reason='One or more new tests errored or were skipped rather than failing on a security assertion.')
                if passed:
                    return dict(ok=False, stage='base_test_not_red', **details,
                                passed_on_base=passed,
                                reason='One or more new tests passed on unfixed base_ref.')
                details['verified_red_tests'] = sorted(labels)
            return dict(ok=True, stage='red_then_green_verified', **details)
    except (OSError, RuntimeError, ValueError, SyntaxError) as exc:
        if 'changed_existing_tests' in context:
            return dict(ok=False, stage='error', **context, reason=str(exc))
        if isinstance(exc, OSError):
            raise RuntimeError(f'Cannot construct isolated test trees: {exc}') from exc
        if isinstance(exc, SyntaxError):
            raise ValueError(f'Cannot parse selected test file: {exc}') from exc
        raise


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description='Verify new tests fail on base and tests pass on HEAD')
    parser.add_argument('--repo', type=Path, default=Path('.'))
    parser.add_argument('--base', required=True)
    parser.add_argument('--tests', nargs='+')
    parser.add_argument('--allow-dirty', action='store_true')
    parser.add_argument('--timeout', type=int, default=120)
    parser.add_argument('--pass-env', action='append', default=[], metavar='NAME')
    parser.add_argument('--allow-existing-test-change', action='append', default=[], metavar='FILE::TEST')
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--test-cmd', nargs=argparse.REMAINDER, required=True,
                        help='Command and arguments; place this option last.')
    args = parser.parse_args(argv)
    exit_code = None
    try:
        result = run_red_green_gate(args.repo, args.base, args.test_cmd,
                                   test_files=args.tests, allow_dirty=args.allow_dirty,
                                   timeout_s=args.timeout, pass_env=tuple(args.pass_env),
                                   allow_existing_test_changes=tuple(args.allow_existing_test_change))
        if result['stage'] == 'error':
            exit_code = 2
    except (ValueError, RuntimeError) as exc:
        result = dict(ok=False, stage='error', reason=str(exc))
        exit_code = 2
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(result['stage'])
        for key in ('changed_existing_tests', 'base_behaviour_checks', 'approved_behaviour_changes'):
            if result.get(key):
                print(key + ': ' + ', '.join(result[key]))
        for key in ('weakened_tests', 'changed_behaviour_tests'):
            if result.get(key):
                print(key + ': ' + json.dumps(result[key], sort_keys=True))
        if not result['ok']:
            reason = (result.get('reason') or '').strip()
            if reason:
                print(reason)
            if result.get('passed_on_base'):
                print('passed_on_base: ' + ', '.join(result['passed_on_base']))
            for item in result.get('errored_on_base') or []:
                print(item['test'])
                tail = (item.get('tail') or '').strip()
                if tail:
                    print(tail)
            for key in ('head_output', 'base_output'):
                detail = (result.get(key) or '').strip()
                if detail:
                    print(detail)
    return exit_code if exit_code is not None else (0 if result['ok'] else 1)


# Finding c_3e83277b: changed test helpers now seed transitive BASE test checks;
# their BASE files are restored on HEAD alongside dependent test files.
# Validation: in-memory dependency regression checks passed with -W error.
# All 77 existing tests remain unverified: this workspace contained only .git.
# No files were written. rg was unavailable; python3 performed the read-only check.
if __name__ == '__main__':
    raise SystemExit(main())
