import ast
import os
import stat
import subprocess
from collections import Counter
from pathlib import Path, PurePosixPath

APPROVED_BEHAVIOUR_CHANGES_FILE = ".sov-qa/approved-behaviour-changes"
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_SKIP_DECORATORS = {'skip', 'skipIf', 'skipUnless', 'expectedFailure', 'xfail'}

def load_repo_behaviour_approvals(
    repo_root: Path, base: str, head: str = "HEAD",
    rel_path: str = APPROVED_BEHAVIOUR_CHANGES_FILE,
) -> tuple[str, ...]:
    relative = PurePosixPath(rel_path)
    if (relative.is_absolute() or not relative.parts
            or '..' in relative.parts or '\\' in rel_path or '\x00' in rel_path):
        raise ValueError("invalid_approval_file")
    repo_root = Path(repo_root).resolve()
    target = repo_root
    for index, part in enumerate(relative.parts):
        target = target / part
        try:
            mode = os.lstat(target).st_mode
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(mode):
            raise ValueError("invalid_approval_file")
        if index == len(relative.parts) - 1:
            if not stat.S_ISREG(mode):
                raise ValueError("invalid_approval_file")
        elif not stat.S_ISDIR(mode):
            raise ValueError("invalid_approval_file")
    if not target.resolve().is_relative_to(repo_root):
        raise ValueError("invalid_approval_file")
    rel_path = relative.as_posix()
    try:
        listing = subprocess.run(
            ['git', '-C', str(repo_root), 'ls-tree', '-z', base, '--',
             ':(literal)' + rel_path],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            encoding='utf-8').stdout
        records = [record for record in listing.split('\x00') if record]
        if not records:
            return ()
        if len(records) != 1:
            raise ValueError("invalid_approval_file")
        metadata, filename = records[0].split('\t', 1)
        mode, kind, _oid = metadata.split()
        if filename != rel_path or mode not in ('100644', '100755') or kind != 'blob':
            raise ValueError("invalid_approval_file")
        contents = subprocess.run(
            ['git', '-C', str(repo_root), 'show', f'{base}:{rel_path}'],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            encoding='utf-8').stdout
    except (OSError, subprocess.CalledProcessError) as exc:
        raise RuntimeError(f'Cannot read BASE approval file: {exc}') from exc
    return tuple(entry for line in contents.splitlines()
                 if (entry := line.strip()) and not entry.startswith('#'))

def _aliases(path):
    aliases = {}
    if path.is_file():
        for node in ast.parse(path.read_bytes(), filename=str(path)).body:
            if isinstance(node, ast.Import):
                for item in node.names:
                    aliases[item.asname or item.name.split('.')[0]] = (
                        item.name if item.asname else item.name.split('.')[0])
            elif isinstance(node, ast.ImportFrom):
                for item in node.names:
                    aliases[item.asname or item.name] = '.'.join(
                        part for part in (node.module, item.name) if part)
    return aliases

def _test_methods(path):
    """Collect qualified tests together with all enclosing class decorators."""
    found = {}
    if not path.is_file():
        return found
    tree = ast.parse(path.read_bytes(), filename=str(path))

    def visit(node, prefix=(), class_decorators=()):
        for child in ast.iter_child_nodes(node):
            scope = isinstance(child, (ast.ClassDef, *_FUNCTIONS))
            qualname = (*prefix, child.name) if scope else prefix
            decorators = class_decorators
            if isinstance(child, ast.ClassDef):
                decorators += tuple(child.decorator_list)
            if isinstance(child, _FUNCTIONS) and child.name.startswith('test'):
                name = '.'.join(qualname)
                if name in found:
                    raise ValueError(f'Ambiguous duplicate test method: {path}::{name}')
                found[name] = (child, decorators)
            visit(child, qualname, decorators)

    visit(tree)
    return found

def _class_headers(path):
    """Track class definitions without treating helper edits as test edits."""
    found = {}
    if not path.is_file():
        return found

    def visit(node, prefix=(), headers=()):
        for child in ast.iter_child_nodes(node):
            scope = isinstance(child, (ast.ClassDef, *_FUNCTIONS))
            qualname = (*prefix, child.name) if scope else prefix
            enclosing = headers
            if isinstance(child, ast.ClassDef):
                header = ast.ClassDef(**{key: value for key, value in ast.iter_fields(child)
                                         if key != 'body'}, body=[])
                enclosing += (ast.dump(header),)
            if isinstance(child, _FUNCTIONS) and child.name.startswith('test'):
                found['.'.join(qualname)] = enclosing
            visit(child, qualname, enclosing)

    visit(ast.parse(path.read_bytes(), filename=str(path)))
    return found

def _shared_code(path):
    """Compare module and class code after stripping every test function."""
    if not path.is_file():
        return None

    class StripTests(ast.NodeTransformer):
        def visit_FunctionDef(self, node):
            return None if node.name.startswith('test') else self.generic_visit(node)

        visit_AsyncFunctionDef = visit_FunctionDef

    return ast.dump(StripTests().visit(ast.parse(path.read_bytes(), filename=str(path))))

def _dump_test(method, class_decorators):
    return ast.dump(method), tuple(ast.dump(d) for d in class_decorators)

def _name(node, aliases=None):
    if isinstance(node, ast.Name):
        return (aliases or {}).get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        prefix = _name(node.value, aliases)
        return prefix + '.' + node.attr if prefix else node.attr
    return ''

def _is_skip_decorator(node, aliases=None):
    target = node.func if isinstance(node, ast.Call) else node
    return _name(target, aliases).rsplit('.', 1)[-1] in _SKIP_DECORATORS

def _skip_call(node, aliases=None):
    if not isinstance(node, ast.Call):
        return False
    return _name(node.func, aliases).rsplit('.', 1)[-1] in {'skipTest', 'skip', 'xfail'}

def _skip_markers(method, class_decorators, aliases=None):
    """Track added suppression syntax, including repeated existing markers."""
    markers = Counter()
    for scope, decorators in (('method', method.decorator_list),
                              ('class', class_decorators)):
        for decorator in decorators:
            if _is_skip_decorator(decorator, aliases):
                markers[(scope, ast.dump(decorator))] += 1
    for statement in method.body:
        for node in ast.walk(statement):
            if _skip_call(node, aliases):
                markers[('call', ast.dump(node))] += 1
            elif isinstance(node, ast.Raise) and node.exc is not None:
                target = node.exc.func if isinstance(node.exc, ast.Call) else node.exc
                if _name(target, aliases).rsplit('.', 1)[-1] == 'SkipTest':
                    markers[('raise', ast.dump(node.exc))] += 1
    return markers

def _constant_truth(node):
    if isinstance(node, ast.Constant):
        return bool(node.value)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        truth = _constant_truth(node.operand)
        return None if truth is None else not truth
    return None

def _stops(node, aliases=None):
    if isinstance(node, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
        return True
    if isinstance(node, ast.Expr):
        call = node.value
        return (_skip_call(call, aliases) or isinstance(call, ast.Call)
                and _name(call.func, aliases) in ('sys.exit', 'os._exit'))
    if isinstance(node, (ast.With, ast.AsyncWith)):
        return any(_stops(statement, aliases) for statement in node.body)
    if isinstance(node, ast.Try):
        return any(_stops(statement, aliases) for statement in node.body + node.finalbody)
    if isinstance(node, ast.If):
        truth = _constant_truth(node.test)
        body_stops = any(_stops(statement, aliases) for statement in node.body)
        else_stops = any(_stops(statement, aliases) for statement in node.orelse)
        return (body_stops if truth is True else else_stops if truth is False
                else body_stops and else_stops)
    return False

def _assertion_count(method, aliases=None):
    """Count assertions in sequential blocks, excluding statically dead code."""
    def block(nodes):
        total = 0
        for node in nodes:
            total += walk(node)
            if _stops(node, aliases):
                break
        return total

    def walk(node):
        if isinstance(node, (*_FUNCTIONS, ast.ClassDef, ast.Lambda)):
            return 0
        if isinstance(node, ast.If):
            truth = _constant_truth(node.test)
            return (walk(node.test)
                    + (block(node.body) if truth is not False else 0)
                    + (block(node.orelse) if truth is not True else 0))
        if isinstance(node, ast.While) and _constant_truth(node.test) is False:
            return walk(node.test) + block(node.orelse)
        count = int(isinstance(node, ast.Assert))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            func = node.func
            if (func.attr.startswith('assert') or func.attr == 'fail'
                    or _name(func.value, aliases) == 'pytest'
                    and func.attr in ('raises', 'warns')):
                count += 1
        for _, value in ast.iter_fields(node):
            if isinstance(value, list):
                count += block(item for item in value if isinstance(item, ast.AST))
            elif isinstance(value, ast.AST):
                count += walk(value)
        return count

    return block(method.body)

def affected_existing_methods(base_tree, head_tree, selected_test_files, safe_file):
    """Conservatively verify every existing selected test on HEAD."""
    return [(name, qualname)
            for name in sorted(set(selected_test_files))
            if PurePosixPath(name).suffix == '.py'
            for qualname in sorted(_test_methods(safe_file(Path(base_tree), name)))]

def base_affected_methods(base_tree, head_tree, selected_test_files, safe_file):
    """Select BASE tests changed directly or affected by shared file code."""
    affected = []
    for name in sorted(set(selected_test_files)):
        if PurePosixPath(name).suffix != '.py':
            continue
        old_path, new_path = (safe_file(Path(tree), name) for tree in (base_tree, head_tree))
        before, after = _test_methods(old_path), _test_methods(new_path)
        shared_changed = _shared_code(old_path) != _shared_code(new_path)
        for qualname in sorted(before):
            if (shared_changed or qualname not in after
                    or _dump_test(*before[qualname]) != _dump_test(*after[qualname])):
                affected.append((name, qualname))
    return affected

def _is_test(name):
    path = PurePosixPath(name)
    return path.suffix == '.py' and (
        'tests' in path.parts or 'test' in path.parts[:-1]
        or (len(path.parts) == 1
            and (path.name.startswith('test_') or path.name.endswith('_test.py'))))

def _base_dependencies(base_tree, head_tree, selected, changed_files, safe_file):
    base, head = Path(base_tree), Path(head_tree)
    overlay = set(selected) | {name for name in changed_files if _is_test(name)}
    seeds = {name for name in overlay if safe_file(base, name).is_file()
             and _shared_code(safe_file(base, name)) != _shared_code(safe_file(head, name))}
    files = {path.relative_to(base).as_posix() for path in base.rglob('*.py')
             if _is_test(path.relative_to(base).as_posix())}
    modules = {}
    for name in sorted(files):
        parts = list(PurePosixPath(name).with_suffix('').parts)
        if parts[-1] == '__init__':
            parts.pop()
        for alias in ('.'.join(parts), parts[-1] if parts else ''):
            modules.setdefault(alias, set()).add(name)
    imports = {}
    for name in sorted(files):
        path = PurePosixPath(name)
        package = list(path.parent.parts)
        targets = set()
        for node in ast.walk(ast.parse(safe_file(base, name).read_bytes(), filename=name)):
            if isinstance(node, ast.Import):
                targets.update(item.name for item in node.names)
            elif isinstance(node, ast.ImportFrom):
                prefix = package[:len(package) - node.level + 1] if node.level else []
                module = '.'.join(prefix + ([node.module] if node.module else []))
                targets.add(module)
                targets.update('.'.join(filter(None, (module, item.name))) for item in node.names)
        dependencies = set()
        for target in targets:
            parts = target.split('.')
            for end in range(1, len(parts) + 1):
                dependencies.update(modules.get('.'.join(parts[:end]), ()))
        dependencies.update((parent / 'conftest.py').as_posix() for parent in path.parents
                            if (parent / 'conftest.py').as_posix() in files)
        imports[name] = dependencies
    affected = set(seeds)
    while True:
        dependents = {name for name, dependencies in imports.items() if dependencies & affected}
        if dependents <= affected:
            break
        affected.update(dependents)
    checks = set(base_affected_methods(base, head, selected, safe_file))
    checks.update((name, qualname) for name in sorted(affected)
                  for qualname in _test_methods(safe_file(base, name)))
    return sorted(checks), sorted(overlay | affected)

def diff_test_methods(base_tree, head_tree, selected_test_files, safe_file, changed_files=None):
    """Return three legacy values; with changed_files append BASE checks and overlay paths."""
    selected_test_files = sorted(set(selected_test_files))
    new_methods, changed_existing, weakened = [], [], []
    for name in selected_test_files:
        if PurePosixPath(name).suffix != '.py':
            continue
        old_path, new_path = (safe_file(Path(tree), name) for tree in (base_tree, head_tree))
        before, after = _test_methods(old_path), _test_methods(new_path)
        old_headers, new_headers = _class_headers(old_path), _class_headers(new_path)
        old_aliases, new_aliases = _aliases(old_path), _aliases(new_path)
        new_methods.extend((name, qualname) for qualname in sorted(after.keys() - before.keys()))
        for qualname in sorted(before):
            label = f'{name}::{qualname}'
            old, old_decorators = before[qualname]
            before_count = _assertion_count(old, old_aliases)
            if qualname not in after:
                weakened.append(dict(test=label, before_count=before_count,
                                     after_count=0, deleted=True))
                continue
            new, new_decorators = after[qualname]
            changed = (_dump_test(old, old_decorators) != _dump_test(new, new_decorators)
                       or old_headers[qualname] != new_headers[qualname])
            if changed:
                changed_existing.append(label)
            after_count = _assertion_count(new, new_aliases)
            added_skips = (_skip_markers(new, new_decorators, new_aliases)
                           - _skip_markers(old, old_decorators, old_aliases))
            if after_count < before_count or added_skips:
                weakened.append(dict(test=label, before_count=before_count,
                                     after_count=after_count, deleted=False))
    result = new_methods, sorted(changed_existing), weakened
    if changed_files is None:
        return result
    return (*result, *_base_dependencies(base_tree, head_tree, selected_test_files,
                                        changed_files, safe_file))
