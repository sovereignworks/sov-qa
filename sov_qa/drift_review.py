import argparse
import ast
import json
import os
import subprocess
import tempfile
import tomllib
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

try:
    from sov_qa.skill_gate import validate_skill_dir, validate_vault
except Exception:
    validate_skill_dir = None
    validate_vault = None

SKIP = {'.git', '.venv', '__pycache__', 'node_modules', '.pytest_cache', 'dist', 'build'}


def _docstring_lines(text):
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return set()
    lines = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = getattr(node, 'body', [])
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) and isinstance(body[0].value.value, str):
                start = body[0].lineno
                end = getattr(body[0], 'end_lineno', start) or start
                lines.update(range(start, end + 1))
    return lines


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
            skipped = _docstring_lines(text)
            total = 0
            for number, line in enumerate(text.splitlines(), start=1):
                stripped = line.strip()
                if number not in skipped and stripped and not stripped.startswith('#'):
                    total += 1
            counts[int(is_test)] += total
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
        result = subprocess.run(['git', 'rev-parse', '--short=12', 'HEAD'], cwd=repo_dir, capture_output=True, text=True, check=True, timeout=3)
        head_sha = result.stdout.strip() or 'unknown'
    except (OSError, subprocess.SubprocessError, UnicodeError):
        pass
    status = 'GREEN'
    if src_lines > src_cap or test_lines > test_cap:
        status = 'RED'
    elif src_lines >= 0.9 * src_cap or test_lines >= 0.9 * test_cap:
        status = 'WATCH'
    return dict(name=name, head_sha=head_sha, src_lines=src_lines, src_cap=src_cap, test_lines=test_lines, test_cap=test_cap, status=status)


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
    return dict(name=name, ok=True, status='GREEN', git_sha=str(health.get('git_sha', 'unknown'))[:12], books=books, errors=errors)


def _cell(value):
    return str(value).replace('&', '&amp;').replace('<', '&lt;').replace('|', chr(92) + '|').replace(chr(13), ' ').replace(chr(10), ' ')


def _issue_record(issue, default_severity='ERROR'):
    if isinstance(issue, dict):
        code = str(issue.get('code') or issue.get('type') or issue.get('id') or issue.get('name') or 'issue')
        message = str(issue.get('message') or issue.get('detail') or issue.get('msg') or issue.get('description') or code)
        severity = str(issue.get('severity') or issue.get('level') or issue.get('status') or default_severity).upper()
        path = str(issue.get('path') or issue.get('file') or '')
    elif isinstance(issue, str):
        code, message, severity, path = issue, issue, default_severity, ''
    else:
        code = str(getattr(issue, 'code', None) or getattr(issue, 'type', None) or 'issue')
        message = str(getattr(issue, 'message', None) or getattr(issue, 'detail', None) or code)
        severity = str(getattr(issue, 'severity', None) or getattr(issue, 'level', None) or default_severity).upper()
        path = str(getattr(issue, 'path', '') or '')
    record = dict(code=code, message=message, severity=severity)
    if path:
        record['path'] = path
    return record


def _split_issues(raw):
    errors, warnings = [], []
    def add(issue, default):
        record = _issue_record(issue, default)
        if record['severity'] in {'WARN', 'WARNING', 'WATCH', 'YELLOW'}:
            warnings.append(record)
        else:
            errors.append(record)
    def consume(value, default='ERROR'):
        if value is None:
            return
        if isinstance(value, dict):
            handled = False
            for key, default_sev in [('errors', 'ERROR'), ('error', 'ERROR'), ('warnings', 'WARNING'), ('warning', 'WARNING'), ('issues', 'ERROR'), ('findings', 'ERROR'), ('results', 'ERROR')]:
                if key in value:
                    handled = True
                    inner = value[key]
                    if isinstance(inner, (list, tuple, set)):
                        for item in inner:
                            consume(item, default_sev)
                    else:
                        consume(inner, default_sev)
            if handled:
                return
            if 'code' in value or 'message' in value or 'detail' in value:
                add(value, default)
            elif value.get('ok') is False:
                add(dict(code='check_failed', message='validator reported failure'), 'ERROR')
            return
        if isinstance(value, (list, tuple, set)):
            if isinstance(value, tuple) and len(value) == 2 and all(isinstance(part, (list, tuple, set)) for part in value):
                for item in value[0]:
                    consume(item, 'ERROR')
                for item in value[1]:
                    consume(item, 'WARNING')
                return
            for item in value:
                consume(item, default)
            return
        if hasattr(value, 'errors') or hasattr(value, 'warnings'):
            consume(getattr(value, 'errors', []), 'ERROR')
            consume(getattr(value, 'warnings', []), 'WARNING')
            return
        if isinstance(value, bool):
            if not value:
                add('check_failed', 'ERROR')
            return
        add(value, default)
    consume(raw)
    return errors, warnings


def _status_for(errors, warnings):
    return 'RED' if errors else 'WATCH' if warnings else 'GREEN'


def check_skill_dir(skill_dir) -> dict:
    path = Path(skill_dir)
    if validate_skill_dir is None:
        errors, warnings = [dict(code='skill_gate_unavailable', message='sov_qa.skill_gate is unavailable', severity='ERROR')], []
    else:
        try:
            errors, warnings = _split_issues(validate_skill_dir(path))
        except Exception as exc:
            errors, warnings = [dict(code='validator_error', message=str(exc), severity='ERROR')], []
    return dict(name=path.name or str(path), kind='skill', path=str(path), errors=errors, warnings=warnings, status=_status_for(errors, warnings))


def check_vault(vault) -> dict:
    path = Path(vault)
    if validate_vault is None:
        errors, warnings = [dict(code='skill_gate_unavailable', message='sov_qa.skill_gate is unavailable', severity='ERROR')], []
    else:
        try:
            errors, warnings = _split_issues(validate_vault(path))
        except Exception as exc:
            errors, warnings = [dict(code='validator_error', message=str(exc), severity='ERROR')], []
    return dict(name=path.name or str(path), kind='vault', path=str(path), errors=errors, warnings=warnings, status=_status_for(errors, warnings))


def _coerce_skill_item(item, kind='skill'):
    if isinstance(item, (str, Path)):
        return check_vault(item) if kind == 'vault' else check_skill_dir(item)
    if not isinstance(item, dict):
        record = _issue_record(item)
        return dict(name='unknown', kind=kind, path='', errors=[record], warnings=[], status='RED')
    if 'errors' not in item and 'warnings' not in item and ('path' in item or 'dir' in item or 'root' in item):
        return check_vault(item.get('path') or item.get('dir') or item.get('root')) if kind == 'vault' else check_skill_dir(item.get('path') or item.get('dir') or item.get('root'))
    errors, warnings = _split_issues(item) if ('errors' in item or 'warnings' in item or 'issues' in item or 'findings' in item) else ([], [])
    if isinstance(item.get('errors'), list) and item.get('errors') and isinstance(item['errors'][0], dict):
        errors = [_issue_record(entry, 'ERROR') for entry in item['errors']]
    if isinstance(item.get('warnings'), list) and item.get('warnings') and isinstance(item['warnings'][0], dict):
        warnings = [_issue_record(entry, 'WARNING') for entry in item['warnings']]
    status = str(item.get('status') or _status_for(errors, warnings)).upper()
    status = {'ERROR': 'RED', 'FAIL': 'RED', 'FAILED': 'RED', 'WARN': 'WATCH', 'WARNING': 'WATCH'}.get(status, status)
    if status not in {'GREEN', 'WATCH', 'RED'}:
        status = _status_for(errors, warnings)
    path_value = str(item.get('path') or item.get('dir') or item.get('root') or '')
    name = str(item.get('name') or (Path(path_value).name if path_value else 'unknown'))
    return dict(name=name, kind=str(item.get('kind') or kind), path=path_value, errors=errors, warnings=warnings, status=status)


def _combined_skills(skills, vaults, skill_results, extra):
    items = []
    for source, kind in [(skills, 'skill'), (vaults, 'vault'), (skill_results, 'skill')]:
        if source is None:
            continue
        if isinstance(source, dict) and 'status' not in source and 'errors' not in source and 'path' not in source:
            for key, value in source.items():
                items.append(_coerce_skill_item(value, 'vault' if 'vault' in str(key).lower() else kind))
        elif isinstance(source, (list, tuple, set)):
            for entry in source:
                items.append(_coerce_skill_item(entry, kind))
        else:
            items.append(_coerce_skill_item(source, kind))
    for key in ('skill', 'skills_root', 'vault', 'checks', 'skill_gate', 'skill_checks'):
        if key in extra:
            kind = 'vault' if key == 'vault' else 'skill'
            value = extra[key]
            if isinstance(value, (list, tuple, set)):
                for entry in value:
                    items.append(_coerce_skill_item(entry, kind))
            else:
                items.append(_coerce_skill_item(value, kind))
    return items


def build_drift_review(repos: list[dict], targets: list[dict], *, generated_at: str | None = None, skills=None, vaults=None, skill_results=None, **extra) -> dict:
    generated_at = generated_at if generated_at is not None else datetime.now(timezone.utc).isoformat()
    skill_items = _combined_skills(skills, vaults, skill_results, extra)
    statuses = {item['status'] for item in repos + targets + skill_items}
    verdict = 'OFF TRACK' if 'RED' in statuses else 'WATCH' if 'WATCH' in statuses else 'ON TRACK'
    lines = ['# Periodic Drift & Health Review', '', f'Generated: {_cell(generated_at)}', f'**Verdict: {verdict}**', '', '## Repos', '', '| Repo | HEAD | Source / cap | Tests / cap | Status |', '| --- | --- | --- | --- | --- |']
    for repo in repos:
        values = [repo['name'], repo['head_sha'], f"{repo['src_lines']} / {repo['src_cap']}", f"{repo['test_lines']} / {repo['test_cap']}", repo['status']]
        lines.append('| ' + ' | '.join(map(_cell, values)) + ' |')
    lines += ['', '## Live Targets', '', '| Target | Git SHA | Books | Errors | Status |', '| --- | --- | --- | --- | --- |']
    for target in targets:
        values = [target['name'], target.get('git_sha', '—'), target.get('books', '—'), target.get('errors', '—'), target['status']]
        lines.append('| ' + ' | '.join(map(_cell, values)) + ' |')
    lines += ['', '## Skills & Vault', '', '| Name | Kind | Path | Errors | Warnings | Status |', '| --- | --- | --- | --- | --- | --- |']
    if skill_items:
        for item in skill_items:
            values = [item['name'], item['kind'], item.get('path', ''), len(item.get('errors', [])), len(item.get('warnings', [])), item['status']]
            lines.append('| ' + ' | '.join(map(_cell, values)) + ' |')
            for issue in list(item.get('errors', [])) + list(item.get('warnings', [])):
                lines.append(f"- {_cell(item['name'])}: {_cell(issue.get('severity', ''))} {_cell(issue.get('code', ''))} - {_cell(issue.get('message', ''))}")
    else:
        lines.append('| - | - | - | 0 | 0 | GREEN |')
    actions = []
    for repo in repos:
        if repo['status'] != 'GREEN':
            actions.append(f"- {_cell(repo['name'])}: {repo['status']} - review line budgets.")
    for target in targets:
        if target['status'] != 'GREEN' or target.get('errors', 0):
            actions.append(f"- {_cell(target['name'])}: investigate health or reported errors.")
    for item in skill_items:
        if item['status'] != 'GREEN':
            actions.append(f"- {_cell(item['name'])}: {item['status']} - review skill or vault issues.")
    lines += ['', '## Watch/Action', ''] + (actions or ['- No action required.'])
    vault_items = [item for item in skill_items if item.get('kind') == 'vault']
    return dict(schema_version=1, generated_at=generated_at, verdict=verdict, repos=repos, targets=targets, skills=skill_items, vaults=vault_items, skill_results=skill_items, markdown='\n'.join(lines) + '\n')


def _atomic_write(path: Path, content: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', newline='\n', dir=path.parent, delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(content)
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _check_skills_root(root_path: Path):
    if not root_path.is_dir() or (root_path / 'SKILL.md').exists():
        return [check_skill_dir(root_path)]
    children = sorted(entry for entry in root_path.iterdir() if entry.is_dir())
    skilled = [entry for entry in children if (entry / 'SKILL.md').exists()]
    chosen = skilled or children
    if not chosen:
        return [check_skill_dir(root_path)]
    return [check_skill_dir(entry) for entry in chosen]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Periodic drift and health review')
    parser.add_argument('--repo', action='append', default=[])
    parser.add_argument('--target', action='append', default=[])
    parser.add_argument('--skills-root', action='append', default=[], type=Path)
    parser.add_argument('--vault', action='append', default=[], type=Path)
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
    skill_items = []
    for root_path in args.skills_root:
        skill_items.extend(_check_skills_root(root_path))
    vault_items = [check_vault(path) for path in args.vault]
    review = build_drift_review(repos, targets, skills=skill_items, vaults=vault_items)
    if args.out_md:
        _atomic_write(args.out_md, review['markdown'])
    if args.out_json:
        _atomic_write(args.out_json, json.dumps(review, indent=2) + '\n')
    print(f"VERDICT: {review['verdict']} (repos={len(repos)}, targets={len(targets)})")
    return 2 if review['verdict'] == 'OFF TRACK' else 0


if __name__ == '__main__':
    raise SystemExit(main())
