import argparse
import ast
import io
import json
import operator
import os
import re
import subprocess
import tokenize
from pathlib import Path

from ._thread_collect import thread_collected_and_asserted


_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_UNKNOWN = object()
_COMPARE = {ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt,
            ast.LtE: operator.le, ast.Gt: operator.gt, ast.GtE: operator.ge,
            ast.Is: operator.is_, ast.IsNot: operator.is_not}
_DIFF_HUNK = re.compile(r'^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@', re.MULTILINE)


def _map_head_to_base(head_line: int, hunks: list[tuple[int, int, int, int]]) -> int | None:
    delta = 0
    for _, old_count, new_start, new_count in hunks:
        if new_count > 0:
            if head_line < new_start:
                break
            if head_line < new_start + new_count:
                return None
        elif head_line <= new_start:
            break
        delta += old_count - new_count
    return head_line + delta


def _name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return _name(node.value) + '.' + node.attr
    return ''


def _nodes(root):
    yield root
    for child in ast.iter_child_nodes(root):
        if not isinstance(child, (*_FUNCTIONS, ast.ClassDef)):
            yield from _nodes(child)


def _constant(node):
    if isinstance(node, ast.Constant):
        return node.value
    try:
        if isinstance(node, ast.UnaryOp):
            value = _constant(node.operand)
            if value is _UNKNOWN:
                return _UNKNOWN
            action = {ast.Not: operator.not_, ast.UAdd: operator.pos,
                      ast.USub: operator.neg}.get(type(node.op))
            return action(value) if action else _UNKNOWN
        if isinstance(node, ast.BinOp):
            left, right = _constant(node.left), _constant(node.right)
            if not all(type(value) in (int, float, str) for value in (left, right)):
                return _UNKNOWN
            if isinstance(node.op, ast.Mult):
                if isinstance(left, str) and isinstance(right, int) and len(left) * right > 100000:
                    return _UNKNOWN
                if isinstance(right, str) and isinstance(left, int) and len(right) * left > 100000:
                    return _UNKNOWN
            action = {ast.Add: operator.add, ast.Sub: operator.sub,
                      ast.Mult: operator.mul}.get(type(node.op))
            return action(left, right) if action else _UNKNOWN
        if isinstance(node, ast.Compare):
            left = _constant(node.left)
            unknown = False
            for op, operand in zip(node.ops, node.comparators):
                right = _constant(operand)
                action = _COMPARE.get(type(op))
                if left is _UNKNOWN or right is _UNKNOWN or action is None:
                    unknown = True
                elif not action(left, right):
                    return False
                left = right
            return _UNKNOWN if unknown else True
        if isinstance(node, ast.BoolOp):
            unknown = False
            is_and = isinstance(node.op, ast.And)
            value = _UNKNOWN
            for operand in node.values:
                value = _constant(operand)
                if value is _UNKNOWN:
                    unknown = True
                elif bool(value) != is_and:
                    # An unknown prefix still permits a definite truth value.
                    if unknown:
                        return bool(value) if isinstance(value, bool) else _UNKNOWN
                    return value
            return _UNKNOWN if unknown else value
    except (TypeError, ValueError, OverflowError):
        return _UNKNOWN
    return _UNKNOWN


def _truth(node):
    if isinstance(node, ast.BoolOp):
        values = [_truth(value) for value in node.values]
        decisive = False if isinstance(node.op, ast.And) else True
        if any(value is decisive for value in values):
            return decisive
        if any(value is _UNKNOWN for value in values):
            return _UNKNOWN
        return not decisive
    value = _constant(node)
    return _UNKNOWN if value is _UNKNOWN else bool(value)


def _same(left, right):
    return ast.dump(left) == ast.dump(right)


def _comparison(node):
    value = _constant(node)
    if value is not _UNKNOWN:
        return value
    if isinstance(node, ast.Compare) and len(node.ops) == 1:
        if _same(node.left, node.comparators[0]):
            if isinstance(node.ops[0], (ast.Eq, ast.Is)):
                return True
            if isinstance(node.ops[0], (ast.NotEq, ast.IsNot)):
                return False
    return _UNKNOWN


def _tautology(node):
    if isinstance(node, ast.Assert):
        return _truth(node.test) is True or _comparison(node.test) is True
    if not isinstance(node, ast.Call):
        return False
    name = _name(node.func).split('.')[-1]
    keywords = {keyword.arg: keyword.value for keyword in node.keywords}
    parameter_names = (('expr',),) if name in ('assertTrue', 'assertFalse') else (
        ('first', 'a'), ('second', 'b'))
    args = []
    for index, names in enumerate(parameter_names):
        value = node.args[index] if index < len(node.args) else next(
            (keywords[key] for key in names if key in keywords), None)
        if value is None:
            break
        args.append(value)
    operations = {'assertEqual': ast.Eq, 'assertNotEqual': ast.NotEq,
                  'assertIs': ast.Is, 'assertIsNot': ast.IsNot}
    if name in operations and len(args) >= 2:
        # Preserve detection of self-comparisons, including assertIsNot(x, x).
        if _same(args[0], args[1]):
            return True
        comparison = ast.Compare(left=args[0], ops=[operations[name]()], comparators=[args[1]])
        return _comparison(comparison) is True
    if args and name in ('assertTrue', 'assertFalse'):
        value = _truth(args[0])
        if value is _UNKNOWN:
            value = _comparison(args[0])
        return value is (name == 'assertTrue')
    return False


def _assertion(node):
    if isinstance(node, ast.Assert):
        return True
    if not isinstance(node, ast.Call):
        return False
    name = _name(node.func)
    return (name.split('.')[-1].startswith(('assert', 'fail'))
            or name in ('pytest.raises', 'pytest.warns', 'raises'))


def _empty(stmt):
    return isinstance(stmt, ast.Pass) or (
        isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant)
        and (stmt.value.value is Ellipsis or isinstance(stmt.value.value, str)))


def _bindings(nodes):
    result = {}
    for node in nodes:
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, ast.Name):
                    result.setdefault(target.id, []).append(node.value)
    return result


def scan_test_file(path: Path) -> list[dict]:
    return _scan_test_path(Path(path))


def _scan_test_path(path: Path, *, include_span: bool = False) -> list[dict]:
    try:
        with tokenize.open(path) as stream:
            source = stream.read()
    except (SyntaxError, UnicodeError, OSError) as exc:
        return [_parse_finding(path, exc, include_span=include_span)]
    return _scan_test_source(source, path, include_span=include_span)


def _parse_finding(path: Path, exc: Exception, *, include_span: bool) -> dict:
    line = getattr(exc, 'lineno', None) or 1
    item = dict(file=str(path), line=line, rule='parse_error', message=str(exc))
    if include_span:
        item['end_line'] = line
    return item


def _scan_test_source(source: str, path: Path, *, include_span: bool = False) -> list[dict]:
    findings, seen = [], set()

    def report(node, rule, message):
        line = getattr(node, 'lineno', 1)
        if (line, rule) not in seen:
            seen.add((line, rule))
            item = dict(file=str(path), line=line, rule=rule, message=message)
            if include_span:
                item['end_line'] = getattr(node, 'end_lineno', None) or line
            findings.append(item)

    try:
        tree = ast.parse(source, filename=str(path))
    except (SyntaxError, UnicodeError, OSError) as exc:
        return [_parse_finding(path, exc, include_span=include_span)]

    test_functions = {node for node in ast.walk(tree)
                      if isinstance(node, _FUNCTIONS) and node.name.startswith('test')}
    if path.name == 'conftest.py' or 'tests' in path.parts:
        # Include helper scopes in the existing test-scope checks. Preserve the
        # original test identities for the test-only assertion requirement.
        for node in ast.walk(tree):
            if isinstance(node, _FUNCTIONS) and node not in test_functions:
                node.name = 'test_helper_' + node.name
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    aliases = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                aliases[alias.asname or alias.name.split('.')[0]] = (
                    alias.name if alias.asname else alias.name.split('.')[0])
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                aliases[alias.asname or alias.name] = (node.module or '') + '.' + alias.name

    def resolved(node):
        if isinstance(node, ast.Call) and _name(node.func) in ('getattr', 'builtins.getattr'):
            if len(node.args) >= 2:
                attr = _constant(node.args[1])
                if isinstance(attr, str):
                    return resolved(node.args[0]) + '.' + attr
        if isinstance(node, ast.Attribute):
            return resolved(node.value) + '.' + node.attr
        name = _name(node)
        return aliases.get(name, name)

    def ancestors(node):
        while node in parents:
            node = parents[node]
            yield node

    def assertion(node):
        return _assertion(node) or (isinstance(node, ast.Call)
                                   and resolved(node.func) in ('pytest.raises', 'pytest.warns'))

    def broad(node):
        return node is None or any(resolved(part) in (
            'Exception', 'BaseException', 'builtins.Exception', 'builtins.BaseException')
            for part in ast.walk(node))

    def cleanup(node):
        child = node
        for parent in ancestors(node):
            if isinstance(parent, (ast.Try, ast.TryStar)) and child in parent.finalbody:
                return True
            if isinstance(parent, _FUNCTIONS):
                break
            child = parent
        return False

    def conditional(node):
        child = node
        for parent in ancestors(node):
            if isinstance(parent, _FUNCTIONS):
                break
            if isinstance(parent, ast.If):
                truth = _truth(parent.test)
                if truth is _UNKNOWN or (child in parent.body and truth is False):
                    return True
                if child in parent.orelse and truth is True:
                    return True
            if isinstance(parent, (ast.For, ast.AsyncFor, ast.Match, ast.ExceptHandler)):
                return True
            if isinstance(parent, ast.While) and _truth(parent.test) is not True:
                return True
            child = parent
        return False

    bindings = _bindings(ast.walk(tree))

    def python_path(node, visited=frozenset()):
        value = _constant(node)
        if isinstance(value, str) and (value == '__file__' or value.endswith(('.py', '.pyw'))):
            return True
        if isinstance(node, ast.Attribute) and node.attr == '__file__':
            return True
        if isinstance(node, ast.Name):
            if node.id == '__file__':
                return True
            return node.id not in visited and any(
                python_path(value, visited | {node.id}) for value in bindings.get(node.id, []))
        return any(python_path(child, visited) for child in ast.iter_child_nodes(node))

    for node in ast.walk(tree):
        if isinstance(node, (*_FUNCTIONS, ast.ClassDef)):
            if isinstance(node, ast.ClassDef) or node.name.startswith('test'):
                for decorator in node.decorator_list:
                    call = decorator if isinstance(decorator, ast.Call) else None
                    name = resolved(call.func if call else decorator)
                    condition = _UNKNOWN
                    if call:
                        condition = _truth(call.args[0]) if call.args else next(
                            (_truth(kw.value) for kw in call.keywords if kw.arg == 'condition'), _UNKNOWN)
                    skip = name in ('unittest.skip', 'pytest.mark.skip')
                    skip |= name in ('unittest.skipIf', 'pytest.mark.skipif') and condition is True
                    skip |= name == 'unittest.skipUnless' and condition is False
                    if skip:
                        report(decorator, 'unconditional_skip', 'Unconditional test skip.')
            if node in test_functions:
                if not any(assertion(part) for part in _nodes(node)):
                    report(node, 'zero_assertions', 'Test has no assertion or recognized verification call.')
        if isinstance(node, ast.ExceptHandler):
            body = [part for stmt in node.body for part in _nodes(stmt)]
            verifies = any((assertion(part) and not _tautology(part))
                           or isinstance(part, ast.Raise) for part in body)
            verifies |= not broad(node.type) and any(
                isinstance(part, ast.Call)
                and (resolved(part.func) == 'pytest.skip'
                     or _name(part.func) == 'self.skipTest') for part in body)
            verifies |= thread_collected_and_asserted(node, tree, parents, resolved, ancestors)
            flags = {target.id for part in body if isinstance(part, ast.Assign)
                     and isinstance(part.value, ast.Constant) and part.value.value is True
                     for target in part.targets if isinstance(target, ast.Name)}
            scope = next((part for part in ancestors(node) if isinstance(part, _FUNCTIONS)), tree)
            expected_flag = any(
                getattr(item, 'lineno', 0) > node.end_lineno and (
                    isinstance(item, ast.Assert) and isinstance(item.test, ast.Name)
                    and item.test.id in flags or isinstance(item, ast.Call)
                    and _name(item.func).split('.')[-1] == 'assertTrue' and item.args
                    and isinstance(item.args[0], ast.Name) and item.args[0].id in flags)
                for item in _nodes(scope))
            if not verifies and not expected_flag and not (cleanup(node) and not broad(node.type)):
                report(node, 'swallowed_exception', 'Exception handler hides failure without verification.')
        if isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                call = item.context_expr
                if isinstance(call, ast.Call) and resolved(call.func) == 'contextlib.suppress':
                    report(node, 'swallowed_exception', 'contextlib.suppress hides failures.')
        dead = isinstance(node, (ast.If, ast.IfExp)) and _truth(node.test) is not _UNKNOWN
        dead |= isinstance(node, ast.While) and _truth(node.test) is False
        if dead or _tautology(node):
            report(node, 'tautological_or_dead_branch', 'Constant branch or tautological assertion.')
        if isinstance(node, ast.Raise):
            exc = node.exc.func if isinstance(node.exc, ast.Call) else node.exc
            if resolved(exc) in ('unittest.SkipTest', 'SkipTest') and not conditional(node):
                report(node, 'unconditional_skip', 'Unconditional test skip.')
        if not isinstance(node, ast.Call):
            continue
        name = resolved(node.func)
        if (name == 'pytest.skip' or _name(node.func) == 'self.skipTest') and not conditional(node):
            report(node, 'unconditional_skip', 'Unconditional test skip.')
        read = name in ('inspect.getsource', 'inspect.getsourcelines')
        readers = ('open', 'builtins.open', 'io.open', 'tokenize.open',
                   'codecs.open', 'io.FileIO', 'os.open', 'linecache.getlines')
        paths = list(node.args[:1]) + [
            keyword.value for keyword in node.keywords
            if keyword.arg in ('file', 'path', 'filename')]
        read |= name in readers and any(python_path(value) for value in paths)
        read |= (isinstance(node.func, ast.Attribute)
                 and node.func.attr in ('read_text', 'read_bytes', 'open')
                 and python_path(node.func.value))
        if read:
            report(node, 'source_grep_test', 'Test reads Python source.')
        if name in ('patch', 'patch.object', 'patch.multiple', 'unittest.mock.patch',
                    'unittest.mock.patch.object', 'unittest.mock.patch.multiple',
                    'mock.patch', 'mock.patch.object', 'mock.patch.multiple'):
            targets = list(node.args[:1]) + [kw.value for kw in node.keywords if kw.arg == 'target']
            for target in targets:
                value = _constant(target)
                value = value if isinstance(value, str) else resolved(target)
                if any(driver in value for driver in ('psycopg', 'psycopg2', 'django.db', 'sqlalchemy')):
                    report(node, 'mocked_real_db_test', 'Database integration test mocks a database driver.')
    return sorted(findings, key=lambda item: (item['line'], item['rule']))


def _input_error(path: Path, message: str) -> dict:
    return dict(ok=False, files_scanned=0, findings=[dict(
        file=str(path), line=1, rule='input_error', message=message)])


def _git(directory: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ['git', '-C', str(directory), '--literal-pathspecs', *args],
        capture_output=True, check=False,
    )


def _base_source(raw: bytes) -> str:
    import io

    try:
        encoding = tokenize.detect_encoding(io.BytesIO(raw).readline)[0]
    except (LookupError, SyntaxError):
        encoding = 'utf-8'
    try:
        return raw.decode(encoding)
    except LookupError:
        return raw.decode('utf-8')


def scan_tests(target: Path, *, base_ref: str | None = None, repo: Path | None = None) -> dict:
    from collections import Counter

    target = Path(target)
    if not target.exists():
        return _input_error(target, 'Path does not exist.')
    files = [target] if target.is_file() else sorted(
        path for path in target.rglob('*.py')
        if (path.name.startswith('test') or path.name.endswith('_test.py')
            or path.name == 'conftest.py' or 'tests' in path.parts)
        and not {'.git', '__pycache__', '.venv'}.intersection(path.relative_to(target).parts))
    if not base_ref:
        findings = [finding for path in files for finding in scan_test_file(path)]
        return dict(ok=not findings, files_scanned=len(files), findings=findings)

    try:
        if repo is not None:
            repo_root = Path(repo).resolve()
        else:
            start_dir = target.resolve().parent if target.is_file() else target.resolve()
            result = _git(start_dir, 'rev-parse', '--show-toplevel')
            root = result.stdout.removesuffix(b'\n')
            if result.returncode or not root:
                return _input_error(target, 'Could not resolve a Git repository root.')
            repo_root = Path(os.fsdecode(root)).resolve()

        result = _git(repo_root, 'merge-base', '--', base_ref, 'HEAD')
        merge_base = os.fsdecode(result.stdout.strip())
        if result.returncode or not merge_base:
            return _input_error(target, f'Could not compute merge base for {base_ref!r} and HEAD.')
    except (OSError, RuntimeError, ValueError) as exc:
        return _input_error(target, str(exc))

    blocking, baseline = [], []
    for path in files:
        try:
            resolved_path = path.resolve()
            rel_posix = resolved_path.relative_to(repo_root).as_posix()
        except ValueError:
            return _input_error(path, f'Path is outside the Git repository root {repo_root}.')
        except (OSError, RuntimeError) as exc:
            return _input_error(path, str(exc))

        try:
            base_path = f'{merge_base}:{rel_posix}'
            result = _git(repo_root, 'cat-file', '-e', '--', base_path)
            is_new = result.returncode != 0
            hunks = []
            added_lines = set()
            deleted_after_lines = set()
            base_loc_counts = Counter()
            if not is_new:
                result = _git(repo_root, 'diff', '-U0', '--no-renames', '--no-color',
                              '--no-ext-diff', '--no-textconv', '--text', merge_base, '--', rel_posix)
                if result.returncode:
                    detail = os.fsdecode(result.stderr).strip()
                    return _input_error(path, detail or 'Could not compute Git diff.')
                for match in _DIFF_HUNK.finditer(os.fsdecode(result.stdout)):
                    old_start, old_count, new_start, new_count = (
                        int(value) if value is not None else 1 for value in match.groups())
                    hunks.append((old_start, old_count, new_start, new_count))
                    if new_count > 0:
                        added_lines.update(range(new_start, new_start + new_count))
                    elif old_count > 0:
                        deleted_after_lines.add(new_start)

                result = _git(repo_root, 'show', base_path)
                if result.returncode:
                    detail = os.fsdecode(result.stderr).strip()
                    return _input_error(path, detail or 'Could not read the Git base file.')
                base_bytes = result.stdout
                if not hunks and resolved_path.read_bytes() != base_bytes:
                    is_new = True
                if not is_new:
                    base_source = _base_source(base_bytes)
                    base_items = _scan_test_source(base_source, path, include_span=True)
                    base_loc_counts.update(
                        (item['line'], item['rule'], item['message']) for item in base_items)
        except (OSError, ValueError) as exc:
            return _input_error(path, str(exc))

        for item in _scan_test_path(path, include_span=True):
            end_line = item.pop('end_line')
            start_line = item['line']
            base_line = _map_head_to_base(start_line, hunks)
            key = (base_line, item['rule'], item['message'])
            if (
                not is_new
                and item['rule'] != 'parse_error'
                and base_line is not None
                and base_loc_counts[key] > 0
                and not any(line in added_lines for line in range(start_line, end_line + 1))
                and not any(start_line <= deletion < end_line for deletion in deleted_after_lines)
            ):
                base_loc_counts[key] -= 1
                baseline.append(item)
            else:
                blocking.append(item)

    return dict(
        ok=not blocking,
        files_scanned=len(files),
        findings=blocking,
        baseline_findings=baseline,
        baseline_count=len(baseline),
        base_ref=base_ref,
        merge_base=merge_base,
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description='Static test integrity gate')
    parser.add_argument('path', type=Path)
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--base', default=None,
                        help='Git base ref for added-line diff scoping; defaults to BASE_SHA env var if set')
    parser.add_argument('--repo', type=Path, default=None,
                        help='Git repository root for --base diff scoping')
    parser.add_argument('--all-lines', action='store_true',
                        help='Scan all lines even when BASE_SHA is set in the environment')
    args = parser.parse_args(argv)

    if args.all_lines:
        base_ref = None
    elif args.base is not None:
        base_ref = args.base.strip() or None
    else:
        base_ref = (os.environ.get('BASE_SHA') or '').strip() or None

    result = scan_tests(args.path, base_ref=base_ref, repo=args.repo)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        lines = ['OK'] if result['ok'] else [
            f"{item['file']}:{item['line']}: {item['rule']}: {item['message']}"
            for item in result['findings']
        ]
        baseline = result.get('baseline_findings')
        if baseline:
            lines.append(
                f'baseline_summary: {len(baseline)} pre-existing finding(s) outside added lines (non-blocking)')
            lines.extend(
                f"baseline (non-blocking): {item['file']}:{item['line']}: {item['rule']}: {item['message']}"
                for item in baseline
            )
        print('\n'.join(lines))
    return 0 if result['ok'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
