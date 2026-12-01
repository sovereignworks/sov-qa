import argparse
import json
import os
import subprocess
import tempfile
import tomllib
import urllib.request
from datetime import datetime, timezone
from pathlib import Path


SKIP = {'.git', '.venv', '__pycache__', 'node_modules', '.pytest_cache', 'dist', 'build'}


def count_repo_lines(repo_dir: Path) -> tuple[int, int]:
    if not repo_dir.is_dir():
        raise NotADirectoryError(repo_dir)
    counts = [0, 0]
    def fail(error):
        raise error
    for root, dirs, files in os.walk(repo_dir, onerror=fail):
        dirs[:] = [directory for directory in dirs if directory not in SKIP]
        for name in files:
            if not name.endswith('.py'):
                continue
            path = Path(root) / name
            is_test = 'tests' in path.relative_to(repo_dir).parts[:-1] or name.startswith('test_')
            if is_test and 'regression' in name:
                continue
            text = path.read_text(encoding='utf-8', errors='ignore')
            counts[int(is_test)] += sum(1 for ln in text.splitlines() if (s := ln.strip()) and not s.startswith("#"))
    return tuple(counts)


def read_repo_limits(repo_dir: Path, default_src: int = 2500, default_test: int = 1500) -> tuple[int, int]:
    path = repo_dir / 'sov-program.toml'
    limits = {}
    if path.exists():
        with path.open('rb') as stream:
            limits = tomllib.load(stream).get('limits', {})
    return limits.get('max_src_lines', default_src), limits.get('max_test_lines', default_test)


def check_repo(name: str, repo_dir: Path, *, max_src: int | None = None, max_test: int | None = None) -> dict:
    src_lines, test_lines = count_repo_lines(repo_dir)
    src_cap, test_cap = read_repo_limits(repo_dir)
    src_cap = src_cap if max_src is None else max_src
    test_cap = test_cap if max_test is None else max_test
    head_sha = 'unknown'
    try:
        result = subprocess.run(['git', 'rev-parse', '--short=12', 'HEAD'], cwd=repo_dir,
                                capture_output=True, text=True, check=True, timeout=3)
        head_sha = result.stdout.strip() or 'unknown'
    except (OSError, subprocess.SubprocessError, UnicodeError):
        pass
    status = 'GREEN'
    if src_lines > src_cap or test_lines > test_cap:
        status = 'RED'
    elif src_lines >= 0.9 * src_cap or test_lines >= 0.9 * test_cap:
        status = 'WATCH'
    return dict(name=name, head_sha=head_sha, src_lines=src_lines, src_cap=src_cap,
                test_lines=test_lines, test_cap=test_cap, status=status)


def _http(url):
    with urllib.request.urlopen(url, timeout=3) as response:
        return json.loads(response.read(262144))


def check_target(name: str, base_url: str, *, http_fn=None) -> dict:
    fetch = _http if http_fn is None else http_fn
    base = base_url.rstrip('/')
    try:
        health = fetch(base + '/health')
        if not isinstance(health, dict) or health.get('ok') is not True:
            raise ValueError('unhealthy')
    except Exception:
        return dict(name=name, ok=False, status='RED', error='unreachable')
    books, errors = 0, 0
    try:
        reports = fetch(base + '/api/reports')
        entries = reports.get('books', [])
        if not isinstance(entries, list):
            raise ValueError('invalid books')
        total = sum(int(book.get('error_count', 0)) for book in entries)
        books, errors = len(entries), total
    except Exception:
        pass
    return dict(name=name, ok=True, status='GREEN',
                git_sha=str(health.get('git_sha', 'unknown'))[:12], books=books, errors=errors)


def _cell(value):
    return str(value).replace('&', '&amp;').replace('<', '&lt;').replace('|', '\\|').replace('\r', ' ').replace('\n', ' ')


def build_drift_review(repos: list[dict], targets: list[dict], *, generated_at: str | None = None) -> dict:
    generated_at = generated_at if generated_at is not None else datetime.now(timezone.utc).isoformat()
    statuses = {item['status'] for item in repos + targets}
    verdict = 'OFF TRACK' if 'RED' in statuses else 'WATCH' if 'WATCH' in statuses else 'ON TRACK'
    lines = ['# Periodic Drift & Health Review', '', f'Generated: {_cell(generated_at)}',
             f'**Verdict: {verdict}**', '', '## Repos', '',
             '| Repo | HEAD | Source / cap | Tests / cap | Status |',
             '| --- | --- | --- | --- | --- |']
    for repo in repos:
        values = [repo['name'], repo['head_sha'], f"{repo['src_lines']} / {repo['src_cap']}",
                  f"{repo['test_lines']} / {repo['test_cap']}", repo['status']]
        lines.append('| ' + ' | '.join(map(_cell, values)) + ' |')
    lines += ['', '## Live Targets', '', '| Target | Git SHA | Books | Errors | Status |',
              '| --- | --- | --- | --- | --- |']
    for target in targets:
        values = [target['name'], target.get('git_sha', '—'), target.get('books', '—'),
                  target.get('errors', '—'), target['status']]
        lines.append('| ' + ' | '.join(map(_cell, values)) + ' |')
    actions = []
    for repo in repos:
        if repo['status'] != 'GREEN':
            actions.append(f"- {_cell(repo['name'])}: {repo['status']} — review line budgets.")
    for target in targets:
        if target['status'] != 'GREEN' or target.get('errors', 0):
            actions.append(f"- {_cell(target['name'])}: investigate health or reported errors.")
    lines += ['', '## Watch/Action', ''] + (actions or ['- No action required.'])
    return dict(schema_version=1, generated_at=generated_at, verdict=verdict,
                repos=repos, targets=targets, markdown='\n'.join(lines) + '\n')


def _atomic_write(path: Path, content: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', newline='\n',
                                         dir=path.parent, delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(content)
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Periodic drift and health review')
    parser.add_argument('--repo', action='append', default=[])
    parser.add_argument('--target', action='append', default=[])
    parser.add_argument('--out-md', type=Path)
    parser.add_argument('--out-json', type=Path)
    args = parser.parse_args(argv)
    repos, targets = [], []
    for kind, specs in [('repo', args.repo), ('target', args.target)]:
        for spec in specs:
            name, separator, value = spec.partition('=')
            if not separator or not name or not value:
                parser.error(f'--{kind} requires name=value')
            if kind == 'target':
                targets.append(check_target(name, value))
                continue
            parts = value.rsplit(':', 2)
            caps = {}
            if len(parts) == 3 and all(part.isdecimal() for part in parts[1:]):
                value = parts[0]
                caps = dict(max_src=int(parts[1]), max_test=int(parts[2]))
            repos.append(check_repo(name, Path(value), **caps))
    review = build_drift_review(repos, targets)
    if args.out_md:
        _atomic_write(args.out_md, review['markdown'])
    if args.out_json:
        _atomic_write(args.out_json, json.dumps(review, indent=2) + '\n')
    print(f"VERDICT: {review['verdict']} (repos={len(repos)}, targets={len(targets)})")
    return 2 if review['verdict'] == 'OFF TRACK' else 0


if __name__ == '__main__':
    raise SystemExit(main())
