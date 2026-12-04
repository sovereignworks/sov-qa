"""Run the full unittest suite against byte-spliced mutants on changed lines.

The baseline must emit a valid, passing unittest summary. Each invocation
starts from a fresh copy of the same source snapshot.
"""

from __future__ import annotations

import argparse
import ast
import json
import math
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
from pathlib import Path, PurePosixPath

from ._mutate_strengthen import _mutate, find_candidate_mutants
from .ci_evidence import CiEvidenceError, parse_unittest_summary

_TOOL = 'sov_qa.mutation_gate'
_HUNK = re.compile(rb'^@@ -[0-9]+(?:,[0-9]+)? \+([0-9]+)(?:,([0-9]+))? @@')
_ENV_NAME = re.compile(r'[A-Za-z_][A-Za-z0-9_]*')
_FAILURE = re.compile(r'^FAIL: ', re.MULTILINE)
_ERROR = re.compile(r'^ERROR:', re.MULTILINE)


def _environment(pass_env):
    env = {
        'PATH': os.pathsep.join((str(Path(sys.executable).parent), os.defpath)),
        'LC_ALL': 'C',
        'NO_COLOR': '1',
    }
    for name in pass_env:
        if name in os.environ:
            env[name] = os.environ[name]
    env['PYTHONDONTWRITEBYTECODE'] = '1'
    return env


def _git(repo, *args):
    return subprocess.run(
        ['git', '-c', 'core.fsmonitor=false', '-c', 'core.quotePath=true',
         '-C', str(repo), *args],
        env=_environment(()), capture_output=True, check=True,
    ).stdout


def _relative_path(name):
    path = PurePosixPath(name)
    if (path.is_absolute() or not path.parts or '..' in path.parts
            or (os.name == 'nt' and ('\\' in name or ':' in name))):
        raise ValueError('invalid repository path')
    return path


def _diff_path(header):
    if header.startswith(b'"'):
        header = ast.literal_eval('b' + header.removesuffix(b'\t').decode('ascii'))
    else:
        header = header.removesuffix(b'\t')
    if not header.startswith(b'b/'):
        raise ValueError('invalid destination in git diff')
    return _relative_path(os.fsdecode(header[2:]))


def _changed_lines(repo, revision, selected):
    diff = _git(
        repo, 'diff', '--no-ext-diff', '--no-textconv', '--no-color',
        '--src-prefix=a/', '--dst-prefix=b/', '--submodule=short',
        '--find-renames', '--diff-filter=AMRT', '--unified=0',
        '--inter-hunk-context=0', revision, '--', '*.py',
    )
    changed = {}
    destination = None
    in_hunks = False
    for entry in diff.split(b'\n'):
        if entry.startswith(b'diff --git '):
            destination = None
            in_hunks = False
        elif not in_hunks and entry.startswith(b'+++ ') and entry != b'+++ /dev/null':
            destination = _diff_path(entry[4:])
        elif match := _HUNK.match(entry):
            in_hunks = True
            if (destination is None or destination.suffix != '.py'
                    or 'tests' in destination.parts[:-1]
                    or (selected and destination not in selected)):
                continue
            start = int(match[1])
            count = 1 if match[2] is None else int(match[2])
            if count:
                changed.setdefault(destination, set()).update(range(start, start + count))
    return changed


def _snapshot(repo, destination, allow_dirty):
    args = ['ls-files', '-z', '--cached']
    if allow_dirty:
        args.extend(('--others', '--exclude-standard'))
    destination.mkdir()
    for raw in sorted(set(_git(repo, *args).split(b'\0')) - {b''}):
        rel = _relative_path(os.fsdecode(raw))
        if (any(part in {'.git', '__pycache__'} for part in rel.parts)
                or rel.suffix == '.pyc'):
            continue
        source = repo.joinpath(*rel.parts)
        if source.parent.resolve() != source.parent:
            raise ValueError('symlink in repository path')
        try:
            mode = source.lstat().st_mode
        except FileNotFoundError:
            if allow_dirty:
                continue
            raise
        target = destination.joinpath(*rel.parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        if stat.S_ISLNK(mode):
            link = os.readlink(source)
            if Path(link).is_absolute() or not source.resolve().is_relative_to(repo):
                raise ValueError('symlink points outside repository snapshot')
            # The link must also stay inside the snapshot when a target is absent.
            lexical_target = Path(os.path.abspath(source.parent / link))
            if not lexical_target.is_relative_to(repo):
                raise ValueError('symlink points outside repository snapshot')
            target.symlink_to(link)
        elif stat.S_ISREG(mode):
            shutil.copy2(source, target)
        else:
            raise ValueError('unsupported repository entry')


def _run(command, cwd, env, timeout):
    with subprocess.Popen(
        command, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        start_new_session=(os.name == 'posix'),
    ) as process:
        try:
            stdout, stderr = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            if os.name == 'posix':
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            else:
                process.kill()
            process.wait()
            raise
    return process.returncode, (stdout + b'\n' + stderr).decode('utf-8', errors='replace')


def _assertion_failure(text):
    if _ERROR.search(text) is not None:
        return False
    try:
        summary = parse_unittest_summary(text, include_counters=True)
    except CiEvidenceError:
        return False
    counters = summary['counters']
    return (summary['ok'] is False and summary['ran'] > 0
            and counters.get('failures', 0) >= 1 and 'errors' not in counters)


def _classify(snapshot, work, rel, original, mutant, command, env, timeout):
    try:
        shutil.copytree(snapshot, work, symlinks=True)
        target = work.joinpath(*rel.parts)
        try:
            target.write_bytes(mutant)
            code, text = _run(command, work, env, timeout)
        finally:
            target.write_bytes(original)
    except subprocess.TimeoutExpired:
        return 'timeout'
    except (OSError, ValueError):
        return 'execution_error'
    if code == 0:
        return 'survivor'
    if code > 0 and _assertion_failure(text):
        return 'killed'
    return 'non_assertion_failure'


def _run_gate(args, mutation):
    repo = Path(args.repo).resolve(strict=True)
    if _git(repo, 'rev-parse', '--show-prefix').strip():
        raise ValueError('--repo must be the repository root')
    if not args.allow_dirty and _git(repo, 'status', '--porcelain=v1', '-z', '--untracked-files=normal'):
        raise ValueError('dirty repository')
    base = _git(repo, 'rev-parse', '--verify', '--end-of-options',
                args.base + '^{commit}').decode('ascii').strip()
    revision = base if args.allow_dirty else base + '...HEAD'
    selected = {_relative_path(name) for name in args.files}
    changed = _changed_lines(repo, revision, selected)
    env = _environment(args.pass_env)
    with tempfile.TemporaryDirectory(prefix='sov-qa-mutation-') as directory:
        root = Path(directory)
        snapshot = root / 'source'
        _snapshot(repo, snapshot, args.allow_dirty)
        baseline = root / 'baseline'
        shutil.copytree(snapshot, baseline, symlinks=True)
        code, text = _run(args.test_cmd, baseline, env, args.timeout)
        if code != 0 or _ERROR.search(text) or _FAILURE.search(text):
            return 'baseline_failed'
        if not parse_unittest_summary(text)['ok']:
            return 'baseline_failed'

        for rel, lines in sorted(changed.items()):
            remaining = args.max_mutants - mutation['mutants']
            if remaining == 0:
                break
            source = snapshot.joinpath(*rel.parts)
            if source.is_symlink():
                continue
            original = source.read_bytes()
            candidates = find_candidate_mutants(
                original, lines, max_per_file=min(args.max_per_file, remaining),
            )
            for kind, line, col, _ in candidates:
                mutant = _mutate(original, kind, line, col)
                item = {'file': rel.as_posix(), 'kind': kind, 'line': line, 'new_line': True}
                mutation['mutants'] += 1
                if mutant is None:
                    result = 'splice_failed'
                else:
                    with tempfile.TemporaryDirectory(prefix='mutant-', dir=root) as run_directory:
                        result = _classify(snapshot, Path(run_directory) / 'repo', rel,
                                           original, mutant, args.test_cmd, env, args.timeout)
                if result == 'killed':
                    mutation['killed'] += 1
                elif result == 'survivor':
                    mutation['survivors'].append(item)
                else:
                    mutation['crash_not_kill'].append({**item, 'reason': result})

    if mutation['crash_not_kill']:
        return 'mutation_crash_not_kill'
    if mutation['survivors']:
        return 'mutation_survivors'
    if not mutation['mutants']:
        return 'no_mutants'
    return 'mutation_verified'


def main(argv=None):
    parser = argparse.ArgumentParser(prog='sov_qa.mutation_gate')
    parser.add_argument('--repo', default='.')
    parser.add_argument('--base', default='origin/main')
    parser.add_argument('--allow-dirty', action='store_true')
    parser.add_argument('--files', action='extend', nargs='+', default=[])
    parser.add_argument('--max-per-file', type=int, default=10)
    parser.add_argument('--max-mutants', type=int, default=25)
    parser.add_argument('--timeout', type=float, default=60)
    parser.add_argument('--pass-env', action='append', default=[])
    parser.add_argument('--strict', action='store_true')
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--test-cmd', nargs=argparse.REMAINDER, required=True,
                        help='test command and arguments; place this option last')
    args = parser.parse_args(argv)
    if args.test_cmd[:1] == ['--']:
        args.test_cmd.pop(0)
    if not args.test_cmd or not args.test_cmd[0]:
        parser.error('--test-cmd requires a command')
    if min(args.max_per_file, args.max_mutants) < 0:
        parser.error('mutation limits must be non-negative')
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error('--timeout must be positive and finite')
    if any(_ENV_NAME.fullmatch(name) is None for name in args.pass_env):
        parser.error('--pass-env requires an environment variable name')

    mutation = {'tool': _TOOL, 'mutants': 0, 'killed': 0,
                'survivors': [], 'crash_not_kill': []}
    try:
        stage = _run_gate(args, mutation)
    except (CiEvidenceError, OSError, RuntimeError, ValueError, SyntaxError,
            subprocess.SubprocessError):
        stage = 'baseline_failed'
    result = {'ok': stage in {'mutation_verified', 'no_mutants'}, 'stage': stage, 'mutation': mutation}
    if args.json:
        print(json.dumps(result))
    else:
        print(f'{stage} ({mutation["killed"]}/{mutation["mutants"]} killed)')
    return int(stage == 'baseline_failed' or (args.strict and stage in {
        'mutation_survivors', 'mutation_crash_not_kill',
    }))


if __name__ == '__main__':
    raise SystemExit(main())
