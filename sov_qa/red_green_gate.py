import argparse
import json
import os
import shutil
import signal
import subprocess
import tempfile
from pathlib import Path, PurePosixPath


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


def _is_test(name):
    path = PurePosixPath(name)
    return path.suffix == '.py' and (
        'tests' in path.parts or 'test' in path.parts[:-1]
        or (len(path.parts) == 1
            and (path.name.startswith('test_')
                 or path.name.endswith('_test.py'))))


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
    # destination was created by this call, and metadata is verified above.
    shutil.rmtree(metadata)
    for name in _names(_git(repo, 'ls-tree', '-rz', '--name-only', revision)):
        _safe_file(destination, name)


def _output(raw):
    if isinstance(raw, bytes):
        raw = raw.decode('utf-8', errors='replace')
    return (raw or '')[-_TAIL:]


def _run(command, tree, timeout_s, pass_env=()):
    # Forward runtime settings and test DSNs, but never caller secrets or Python hooks.
    # This reduces exposure; trusted commands still require an external sandbox
    # if filesystem or network access must be constrained.
    runtime = ('PATH', 'LANG', 'LC_ALL', 'TZ', 'LD_LIBRARY_PATH',
               'DYLD_LIBRARY_PATH', 'VIRTUAL_ENV', 'SSL_CERT_FILE')
    blocked = ('TOKEN', 'SECRET', 'PASSWORD', 'CREDENTIAL', 'API_KEY',
               'APIKEY', 'PRIVATE_KEY', 'PEM')
    env = {}
    for key in os.environ:
        if not (key in runtime or key.endswith(('_TEST_DSN', '_RUNTIME_DSN'))
                or key in pass_env):
            continue
        upper = key.upper()
        if upper.startswith('PYTHON') or any(part in upper for part in blocked):
            continue
        env[key] = os.environ[key]
    env.update(PYTHONDONTWRITEBYTECODE='1', PYTHONNOUSERSITE='1',
               HOME=str(tree), TMPDIR=str(tree), TEMP=str(tree), TMP=str(tree))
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


def run_red_green_gate(
    repo_root: Path,
    base_ref: str,
    test_cmd: list[str],
    *,
    test_files: list[str] | None = None,
    allow_dirty: bool = False,
    timeout_s: int = 120,
    pass_env: tuple[str, ...] = (),
) -> dict:
    """Run trusted commands in copies, with a minimal environment.

    Finding: this is not an OS sandbox. Host filesystem and network isolation
    must be supplied externally for untrusted tests. A new session permits
    timeout cleanup of descendants that remain in the test process group.
    """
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
    changed = _names(_git(repo, 'diff', '--name-only', '-z', revision, '--'))
    untracked = _names(_git(repo, 'ls-files', '-z', '--others', '--exclude-standard')) if allow_dirty else []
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
        if not _safe_file(repo, name).is_file():
            raise ValueError(f'Selected test file is missing or deleted: {name!r}')
    tracked = _names(_git(repo, 'ls-files', '-z'))
    try:
        with tempfile.TemporaryDirectory(prefix='sov-qa-red-green-') as directory:
            root = Path(directory)
            head, base, snapshot = root / 'head_tree', root / 'base_tree', root / 'tests_snapshot'
            for folder in (head, base, snapshot):
                folder.mkdir()
            for name in sorted(set(tracked + untracked + (selected if allow_dirty else []))):
                source = _safe_file(repo, name)
                if source.exists():
                    _copy_file(repo, head, name)
            for name in selected:
                _copy_file(head, snapshot, name)
            try:
                green = _run(test_cmd, head, timeout_s, pass_env=pass_env)
            except subprocess.TimeoutExpired as exc:
                return dict(ok=False, stage='head_timeout', **context,
                            head_output=_output(exc.stdout), reason='HEAD tests timed out.')
            if green.returncode != 0:
                return dict(ok=False, stage='head_green_failed', **context,
                            head_exit_code=green.returncode, head_output=_output(green.stdout))
            _archive(repo, revision, base)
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
            return dict(ok=True, stage='red_then_green_verified', **context,
                        base_exit_code=red.returncode, head_exit_code=0, base_output=_output(red.stdout))
    except OSError as exc:
        raise RuntimeError(f'Cannot construct isolated test trees: {exc}') from exc


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description='Verify changed tests fail on base and pass on HEAD')
    parser.add_argument('--repo', type=Path, default=Path('.'))
    parser.add_argument('--base', required=True)
    parser.add_argument('--tests', nargs='+')
    parser.add_argument('--allow-dirty', action='store_true')
    parser.add_argument('--timeout', type=int, default=120)
    parser.add_argument('--pass-env', action='append', default=[], metavar='NAME')
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--test-cmd', nargs=argparse.REMAINDER, required=True,
                        help='Command and arguments; place this option last.')
    args = parser.parse_args(argv)
    exit_code = None
    try:
        result = run_red_green_gate(args.repo, args.base, args.test_cmd,
                                    test_files=args.tests, allow_dirty=args.allow_dirty,
                                    timeout_s=args.timeout, pass_env=tuple(args.pass_env))
    except (ValueError, RuntimeError) as exc:
        result = dict(ok=False, stage='error', reason=str(exc))
        exit_code = 2
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(result['stage'])
        if not result['ok']:
            for key in ('head_output', 'base_output', 'reason'):
                detail = (result.get(key) or '').strip()
                if detail:
                    print(detail)
    return exit_code if exit_code is not None else (0 if result['ok'] else 1)


if __name__ == '__main__':
    raise SystemExit(main())
