import ast
from collections import Counter
from pathlib import Path, PurePosixPath


_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_SKIP_DECORATORS = {'skip', 'skipIf', 'skipUnless', 'expectedFailure', 'xfail'}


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
            if isinstance(child, _FUNCTIONS) and child.name.startswith('test_'):
                name = '.'.join(qualname)
                if name in found:
                    raise ValueError(f'Ambiguous duplicate test method: {path}::{name}')
                found[name] = (child, decorators)
            visit(child, qualname, decorators)

    visit(tree)
    return found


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
    """Verify all existing selected tests, covering indirect fixture/alias changes.

    This conservative superset includes unchanged methods whose discovery or
    execution can be affected by class, module, or imported helper changes.
    """
    return [(name, qualname)
            for name in sorted(set(selected_test_files))
            if PurePosixPath(name).suffix == '.py'
            for qualname in sorted(_test_methods(safe_file(Path(base_tree), name)))]


def diff_test_methods(base_tree, head_tree, selected_test_files, safe_file):
    """Return new tests, changed labels, and assertion or suppression regressions."""
    new_methods, changed_existing, weakened = [], [], []
    for name in sorted(set(selected_test_files)):
        if PurePosixPath(name).suffix != '.py':
            continue
        old_path, new_path = (safe_file(Path(tree), name) for tree in (base_tree, head_tree))
        before, after = _test_methods(old_path), _test_methods(new_path)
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
            changed = _dump_test(old, old_decorators) != _dump_test(new, new_decorators)
            if changed:
                changed_existing.append(label)
            after_count = _assertion_count(new, new_aliases)
            added_skips = (_skip_markers(new, new_decorators, new_aliases)
                           - _skip_markers(old, old_decorators, old_aliases))
            if after_count < before_count or added_skips:
                weakened.append(dict(test=label, before_count=before_count,
                                     after_count=after_count, deleted=False))
    return new_methods, sorted(changed_existing), weakened
