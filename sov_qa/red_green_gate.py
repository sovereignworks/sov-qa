import argparse
import ast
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


def _unconditional_module_bindings(tree):
    def assigned_names(target):
        if isinstance(target, ast.Name):
            yield target.id
        elif isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                yield from assigned_names(element)
        elif isinstance(target, ast.Starred):
            yield from assigned_names(target.value)

    bound = set()
    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bound.add(stmt.name)
        elif isinstance(stmt, ast.Import):
            bound.update(alias.asname or alias.name.split('.')[0] for alias in stmt.names)
        elif isinstance(stmt, ast.ImportFrom):
            bound.update(alias.asname or alias.name for alias in stmt.names if alias.name != '*')
        elif isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                bound.update(assigned_names(target))
        elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            bound.update(assigned_names(stmt.target))
        elif isinstance(stmt, ast.Raise):
            break

    def is_module_dict(node):
        return (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in ('globals', 'vars')
            and not node.args
            and not node.keywords
        )

    pending = [(stmt, False) for stmt in tree.body]
    while pending:
        current, in_nested = pending.pop()
        if is_module_dict(current) or (
            isinstance(current, ast.Attribute) and current.attr == 'modules'
        ):
            return set()
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            in_nested = True
        elif isinstance(current, ast.Global) and in_nested:
            bound.difference_update(current.names)
        elif isinstance(current, ast.Delete):
            targets = list(current.targets)
            while targets:
                target = targets.pop()
                if isinstance(target, (ast.Tuple, ast.List)):
                    targets.extend(target.elts)
                elif isinstance(target, ast.Name):
                    if not in_nested:
                        bound.discard(target.id)
                else:
                    return set()
        elif isinstance(current, ast.ExceptHandler) and not in_nested:
            if isinstance(current.name, str):
                bound.discard(current.name)
        elif isinstance(current, ast.Call):
            func = current.func
            if (
                isinstance(func, ast.Attribute)
                and func.attr in ('pop', 'clear', 'popitem', '__delitem__')
                and (
                    is_module_dict(func.value)
                    or (isinstance(func.value, ast.Attribute) and func.value.attr == '__dict__')
                )
            ) or (
                isinstance(func, ast.Name) and func.id in ('delattr', 'exec', 'eval')
            ) or (
                isinstance(func, ast.Attribute) and func.attr in ('delattr', '__delattr__')
            ):
                return set()
        pending.extend((child, in_nested) for child in ast.iter_child_nodes(current))
    return bound


def _unconditional_class_bindings(class_node: ast.ClassDef) -> set[str]:
    bound: set[str] = set()
    nested_scopes = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)

    for stmt in class_node.body:
        if isinstance(stmt, ast.Raise):
            break
        if isinstance(stmt, nested_scopes):
            bound.add(stmt.name)
        elif isinstance(stmt, ast.Import):
            bound.update(alias.asname or alias.name.split('.')[0] for alias in stmt.names)
        elif isinstance(stmt, ast.ImportFrom):
            bound.update(alias.asname or alias.name for alias in stmt.names if alias.name != '*')

        targets: list[ast.expr] = []
        if isinstance(stmt, ast.Assign):
            targets.extend(stmt.targets)
        elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            targets.append(stmt.target)
        while targets:
            target = targets.pop()
            if isinstance(target, ast.Name):
                bound.add(target.id)
            elif isinstance(target, (ast.Tuple, ast.List)):
                targets.extend(target.elts)
            elif isinstance(target, ast.Starred):
                targets.append(target.value)

    non_class_names: set[str] = set()
    pending: list[ast.AST] = list(class_node.body)
    while pending:
        current = pending.pop()
        if isinstance(current, nested_scopes):
            continue
        if isinstance(current, (ast.Global, ast.Nonlocal)):
            non_class_names.update(current.names)
        elif isinstance(current, ast.Delete):
            delete_targets = list(current.targets)
            while delete_targets:
                target = delete_targets.pop()
                if isinstance(target, (ast.Tuple, ast.List)):
                    delete_targets.extend(target.elts)
                elif isinstance(target, ast.Name):
                    bound.discard(target.id)
                else:
                    return set()
        elif isinstance(current, ast.ExceptHandler) and isinstance(current.name, str):
            bound.discard(current.name)
        elif isinstance(current, ast.Call):
            func = current.func
            if isinstance(func, ast.Name):
                if func.id in ('delattr', 'exec', 'eval'):
                    return set()
                if func.id in ('locals', 'vars') and not current.args and not current.keywords:
                    return set()
            elif isinstance(func, ast.Attribute) and func.attr in ('delattr', '__delattr__'):
                return set()
        pending.extend(ast.iter_child_nodes(current))
    return bound - non_class_names


def _changed_api_symbols(
    base_tree: Path, head_tree: Path, changed_files: list[str]
) -> dict[str, list[str] | dict[str, list[str]]]:
    functions = (ast.FunctionDef, ast.AsyncFunctionDef)

    def assigned_names(target):
        if isinstance(target, ast.Name):
            yield target.id
        elif isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                yield from assigned_names(element)
        elif isinstance(target, ast.Starred):
            yield from assigned_names(target.value)

    def receiver_attributes(target, receiver_name):
        if isinstance(target, ast.Attribute):
            if isinstance(target.value, ast.Name) and target.value.id == receiver_name:
                yield target.attr
        elif isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                yield from receiver_attributes(element, receiver_name)
        elif isinstance(target, ast.Starred):
            yield from receiver_attributes(target.value, receiver_name)

    def _arg_spec(args_node, *, has_self=False):
        positional_count = len(args_node.posonlyargs) + len(args_node.args)
        return {
            'has_self': bool(has_self),
            'pos_defaults_count': len(args_node.defaults),
            'posonly': [arg.arg for arg in args_node.posonlyargs],
            'args': [arg.arg for arg in args_node.args],
            'kwonly': [arg.arg for arg in args_node.kwonlyargs],
            'required_kwonly': [
                arg.arg for arg, default in zip(args_node.kwonlyargs, args_node.kw_defaults)
                if default is None
            ],
            'vararg': args_node.vararg is not None,
            'kwarg': args_node.kwarg is not None,
            'min_pos': positional_count - len(args_node.defaults),
            'max_pos': None if args_node.vararg is not None else positional_count,
        }

    default_constructor_spec = {
        'has_self': True, 'pos_defaults_count': 0,
        'posonly': [], 'args': ['self'], 'kwonly': [], 'required_kwonly': [],
        'vararg': False, 'kwarg': False, 'min_pos': 1, 'max_pos': 1,
    }

    def _new_always_skips_init(method):
        def returns(node):
            if isinstance(node, (*functions, ast.ClassDef, ast.Lambda)):
                return
            if isinstance(node, ast.Return):
                yield node.value
            for child in ast.iter_child_nodes(node):
                yield from returns(child)

        positional = method.args.posonlyargs or method.args.args
        allocation_receivers = {'object'}
        if positional:
            allocation_receivers.add(positional[0].arg)

        def allocates_instance(node):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                return False
            receiver = node.func.value
            return node.func.attr == '__new__' and (
                isinstance(receiver, ast.Name) and receiver.id in allocation_receivers
                or isinstance(receiver, ast.Call)
                and isinstance(receiver.func, ast.Name) and receiver.func.id == 'super'
            )

        values = [value for stmt in method.body for value in returns(stmt)]
        literals = (ast.Dict, ast.List, ast.Tuple, ast.Set, ast.Constant,
                    ast.ListComp, ast.DictComp, ast.SetComp)
        return bool(values) and all(
            value is None or isinstance(value, literals)
            for value in values
        ) and not any(allocates_instance(node) for node in ast.walk(method))

    def direct_signatures(tree, class_bases=None):
        entries = {}
        assignments = {}

        def visit_method_body(node, class_scope, receiver_name, member_kind):
            if isinstance(node, (*functions, ast.ClassDef)):
                return
            if isinstance(node, ast.AnnAssign) and node.value is None:
                return
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else (node.target,)
                for target in targets:
                    for symbol in receiver_attributes(target, receiver_name):
                        assignments.setdefault((class_scope, member_kind, symbol), []).append(
                            ast.dump(node)
                        )
            if member_kind == 'class_attr':
                return
            for child in ast.iter_child_nodes(node):
                visit_method_body(child, class_scope, receiver_name, member_kind)

        def _may_exit_early(stmt):
            if isinstance(stmt, (*functions, ast.ClassDef)):
                return False
            return isinstance(stmt, (ast.Return, ast.Raise)) or any(
                _may_exit_early(child) for child in ast.iter_child_nodes(stmt)
            )

        def _strip_deleted_attrs(stmt, scope, receiver_name):
            def is_receiver(expr):
                return isinstance(expr, ast.Name) and expr.id == receiver_name

            def is_receiver_dict(expr):
                return (
                    isinstance(expr, ast.Attribute)
                    and expr.attr == '__dict__'
                    and is_receiver(expr.value)
                ) or (
                    isinstance(expr, ast.Call)
                    and isinstance(expr.func, ast.Name)
                    and expr.func.id == 'vars'
                    and len(expr.args) == 1
                    and not expr.keywords
                    and is_receiver(expr.args[0])
                )

            def clear_class_attrs():
                for key in tuple(assignments):
                    if key[:2] == (scope, 'class_attr'):
                        del assignments[key]

            pending = [stmt]
            while pending:
                current = pending.pop()
                if isinstance(current, (*functions, ast.ClassDef)):
                    continue
                if isinstance(current, ast.Delete):
                    targets = list(current.targets)
                    while targets:
                        target = targets.pop()
                        if isinstance(target, (ast.Tuple, ast.List)):
                            targets.extend(target.elts)
                        elif isinstance(target, ast.Attribute) and is_receiver(target.value):
                            if target.attr == '__dict__':
                                clear_class_attrs()
                            else:
                                assignments.pop((scope, 'class_attr', target.attr), None)
                        elif isinstance(target, ast.Subscript) and is_receiver_dict(target.value):
                            clear_class_attrs()
                elif isinstance(current, (ast.Assign, ast.AnnAssign)):
                    targets = current.targets if isinstance(current, ast.Assign) else [current.target]
                    if any(is_receiver_dict(target) for target in targets):
                        clear_class_attrs()
                elif isinstance(current, ast.Call):
                    func = current.func
                    operation = None
                    if isinstance(func, ast.Name):
                        operation = func.id
                    elif isinstance(func, ast.Attribute):
                        operation = func.attr

                    if operation in ('exec', 'eval') or (
                        isinstance(func, ast.Attribute)
                        and operation in ('pop', 'clear', 'popitem')
                        and is_receiver_dict(func.value)
                    ):
                        clear_class_attrs()
                    elif operation in ('delattr', '__delattr__', 'setattr', '__setattr__'):
                        name_index = None
                        if isinstance(func, ast.Attribute) and operation in ('__delattr__', '__setattr__'):
                            receiver = func.value
                            if is_receiver(receiver) or (
                                isinstance(receiver, ast.Call)
                                and isinstance(receiver.func, ast.Name)
                                and receiver.func.id == 'super'
                            ):
                                name_index = 0
                        if name_index is None and current.args and is_receiver(current.args[0]):
                            name_index = 1

                        if name_index is not None:
                            name_arg = current.args[name_index] if len(current.args) > name_index else None
                            if not isinstance(name_arg, ast.Constant) or type(name_arg.value) is not str:
                                clear_class_attrs()
                            elif name_arg.value == '__dict__':
                                clear_class_attrs()
                            elif operation in ('delattr', '__delattr__'):
                                assignments.pop((scope, 'class_attr', name_arg.value), None)
                pending.extend(ast.iter_child_nodes(current))

        def visit(node, scope=(), fields=None):
            if isinstance(node, functions):
                in_class = bool(scope and scope[-1][0] == 'class')
                decorator_names = {
                    decorator.id if isinstance(decorator, ast.Name) else decorator.attr
                    for decorator in node.decorator_list
                    if isinstance(decorator, (ast.Name, ast.Attribute))
                } if in_class else set()
                has_self = in_class and 'staticmethod' not in decorator_names
                spec = _arg_spec(node.args, has_self=has_self)
                if in_class and node.name == '__new__':
                    spec['always_skips_init'] = _new_always_skips_init(node)
                entries[scope, 'function', node.name] = (spec, set())
                positional = node.args.posonlyargs or node.args.args
                if has_self and positional and node.name == '__init__' and 'classmethod' not in decorator_names:
                    for child in node.body:
                        visit_method_body(child, scope, positional[0].arg, 'class_attr')
                        if _may_exit_early(child):
                            break
                    for child in node.body:
                        _strip_deleted_attrs(child, scope, positional[0].arg)
                for child in node.body:
                    visit(child, (*scope, ('function', node.name)))
                return
            if not scope and isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    if alias.name != '*':
                        bound = alias.asname or alias.name
                        entries[(), 'import', bound] = ((node.level, node.module, alias.name), set())
                return
            if not scope and isinstance(node, ast.Import):
                for alias in node.names:
                    bound = alias.asname or alias.name.split('.')[0]
                    entries[(), 'import', bound] = ((alias.name,), set())
                return
            if isinstance(node, ast.ClassDef):
                class_fields = {}
                class_scope = (*scope, ('class', node.name))
                for child in node.body:
                    visit(child, class_scope, class_fields)
                for member in node.body:
                    if isinstance(member, functions):
                        positional = member.args.posonlyargs + member.args.args
                        if positional:
                            for child in member.body:
                                _strip_deleted_attrs(child, class_scope, positional[0].arg)
                surviving = _unconditional_class_bindings(node)
                class_fields = {name: value for name, value in class_fields.items() if name in surviving}
                for s, kind, symbol in list(assignments):
                    if s == class_scope and kind == 'assignment' and symbol not in surviving:
                        del assignments[(s, kind, symbol)]
                for s, kind, symbol in list(entries):
                    if s == class_scope and symbol not in surviving:
                        if kind == 'class':
                            purge_class((s, kind, symbol))
                        elif kind == 'function':
                            del entries[(s, kind, symbol)]
                bases = tuple(ast.dump(base) for base in node.bases)
                keywords = tuple(ast.dump(keyword) for keyword in node.keywords)
                constructors = tuple(
                    entries.get((class_scope, 'function', method), (None, set()))[0]
                    for method in ('__new__', '__init__')
                )
                key = (scope, 'class', node.name)
                entries[key] = ((bases, keywords, class_fields, constructors), set(class_fields))
                if class_bases is not None:
                    class_bases[key] = node.bases
                return
            if isinstance(node, ast.AnnAssign) and node.value is None:
                return
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and (not scope or fields is not None):
                targets = node.targets if isinstance(node, ast.Assign) else (node.target,)
                for target in targets:
                    for symbol in assigned_names(target):
                        assignment = ast.dump(node)
                        assignments.setdefault((scope, 'assignment', symbol), []).append(assignment)
                        if fields is not None:
                            fields.setdefault(symbol, []).append(assignment)
            for child in ast.iter_child_nodes(node):
                visit(child, scope, fields)

        def purge_class(key):
            owner_scope, _, cls_name = key
            nested_prefix = (*owner_scope, ('class', cls_name))
            entries.pop(key, None)
            bindings_by_kind = [entries, assignments]
            if class_bases is not None:
                class_bases.pop(key, None)
                bindings_by_kind.append(class_bases)
            for bindings in bindings_by_kind:
                for binding in list(bindings):
                    if binding[0][:len(nested_prefix)] == nested_prefix:
                        del bindings[binding]

        visit(tree)
        class_keys = [key for key in entries if key[1] == 'class']

        def strip_class_attrs(class_name=None, attr_name=None):
            for key in class_keys:
                if key not in entries or (class_name is not None and key[2] != class_name):
                    continue
                scope, _, name = key
                class_scope = (*scope, ('class', name))
                (bases, keywords, fields, constructors), _ = entries[key]
                if attr_name is None:
                    fields.clear()
                else:
                    fields.pop(attr_name, None)
                for bindings in (assignments, entries):
                    for binding in list(bindings):
                        binding_scope, kind, symbol = binding
                        if binding_scope == class_scope and (attr_name is None or symbol == attr_name):
                            if kind == 'class':
                                purge_class(binding)
                            else:
                                del bindings[binding]
                constructors = tuple(
                    None if attr_name is None or attr_name == method else constructor
                    for method, constructor in zip(('__new__', '__init__'), constructors)
                )
                entries[key] = ((bases, keywords, fields, constructors), set(fields))

        def simple_name(node):
            return node.id if isinstance(node, ast.Name) else None

        for node in ast.walk(tree):
            if isinstance(node, ast.Delete):
                for target in node.targets:
                    for part in ast.walk(target):
                        if isinstance(part, ast.Attribute) and isinstance(part.ctx, ast.Del):
                            class_name = simple_name(part.value)
                            if class_name is not None:
                                strip_class_attrs(class_name, part.attr)
            if isinstance(node, (ast.Attribute, ast.Subscript)) and isinstance(node.ctx, (ast.Store, ast.Del)):
                for part in ast.walk(node):
                    if isinstance(part, ast.Attribute) and part.attr == '__dict__':
                        strip_class_attrs(simple_name(part.value))
            if not isinstance(node, ast.Call):
                continue
            callee = node.func
            name = simple_name(callee)
            if isinstance(callee, ast.Attribute):
                if simple_name(callee.value) in ('builtins', 'object'):
                    name = callee.attr
                if callee.attr in (
                    'clear', 'pop', 'popitem', 'setdefault', 'update',
                    '__setitem__', '__delitem__', '__ior__',
                ):
                    for part in ast.walk(callee.value):
                        if isinstance(part, ast.Attribute) and part.attr == '__dict__':
                            strip_class_attrs(simple_name(part.value))
            if name in ('exec', 'eval'):
                strip_class_attrs()
            elif name in ('setattr', 'delattr'):
                class_name = simple_name(node.args[0]) if node.args else None
                attr = node.args[1] if len(node.args) > 1 else None
                if (
                    name == 'delattr' and class_name is not None
                    and isinstance(attr, ast.Constant) and isinstance(attr.value, str)
                ):
                    strip_class_attrs(class_name, attr.value)
                else:
                    strip_class_attrs(class_name)

        entries.update({key: (value, set()) for key, value in assignments.items()})
        return entries

    head_modules = {}
    object_base = object()

    def head_module(path):
        if path not in head_modules:
            bases = {}
            try:
                tree = ast.parse(path.read_bytes(), filename=str(path))
            except (OSError, SyntaxError, UnicodeError):
                head_modules[path] = ({}, {})
            else:
                head_modules[path] = (direct_signatures(tree, bases), bases)
        return head_modules[path]

    def resolve_head_class(path, scope, parts, seen=frozenset()):
        lookup = (path, scope, parts)
        if lookup in seen:
            return None
        entries, _ = head_module(path)
        name, *tail = parts
        for depth in range(len(scope), -1, -1):
            class_scope = (*scope[:depth], *(('class', part) for part in tail[:-1]))
            if tail:
                class_scope = (*scope[:depth], ('class', name), *class_scope[depth:])
            key = (class_scope, 'class', parts[-1])
            if key in entries:
                return path, key
            if (scope[:depth], 'assignment', name) in entries:
                return None

        binding = entries.get(((), 'import', name))
        if binding is None:
            return object_base if parts in (('object',), ('builtins', 'object')) else None
        imported = binding[0]
        if len(imported) == 1:
            module = tuple(imported[0].split('.'))
            dotted = (*module, *tail) if name != module[0] else (name, *tail)
            if dotted[:len(module)] != module:
                return None
            root = head_tree
        else:
            level, module, imported_name = imported
            root = path.parent
            if level:
                for _ in range(level - 1):
                    if root == head_tree:
                        return None
                    root = root.parent
            else:
                root = head_tree
            dotted = (*(module.split('.') if module else ()), imported_name, *tail)
            if not level and dotted == ('builtins', 'object'):
                return object_base
            # A from-import can name a class re-exported by a package or a submodule.
            package = root.joinpath(*(module.split('.') if module else ())) / '__init__.py'
            if package.is_file():
                resolved = resolve_head_class(package, (), (imported_name, *tail), seen | {lookup})
                if resolved is not None:
                    return resolved

        for end in range(len(dotted) - 1, 0, -1):
            module_path = root.joinpath(*dotted[:end])
            for candidate in (module_path / '__init__.py', module_path.with_suffix('.py')):
                if candidate.is_file():
                    return resolve_head_class(candidate, (), dotted[end:], seen | {lookup})
        return None

    def head_mro(cls, seen=frozenset()):
        if cls is object_base:
            return [cls]
        if cls is None or cls in seen:
            return None
        path, key = cls
        _, bases = head_module(path)
        direct = []
        for base in bases[key]:
            if isinstance(base, ast.Subscript):
                base = base.value
            parts = []
            while isinstance(base, ast.Attribute):
                parts.append(base.attr)
                base = base.value
            if not isinstance(base, ast.Name):
                return None
            direct.append(resolve_head_class(path, key[0], (base.id, *reversed(parts))))
        direct = direct or [object_base]
        if len(set(direct)) != len(direct):
            return None
        sequences = [head_mro(base, seen | {cls}) for base in direct]
        if any(sequence is None for sequence in sequences):
            return None
        sequences.append(direct)
        result = [cls]
        while any(sequences):
            for sequence in sequences:
                if sequence and all(sequence[0] not in other[1:] for other in sequences):
                    candidate = sequence[0]
                    break
            else:
                return None
            result.append(candidate)
            for sequence in sequences:
                if sequence and sequence[0] == candidate:
                    sequence.pop(0)
        return result

    def signatures(tree):
        if tree is not head_ast:
            return direct_signatures(tree)
        bases = {}
        entries = direct_signatures(tree, bases)
        head_modules[head_path] = (entries.copy(), bases)
        previous = direct_signatures(base_ast) if base_ast is not None else {}
        for key in list(bases):
            if key not in entries:
                continue
            (base_exprs, keywords, fields, direct), members = entries[key]
            old_class = previous.get(key)
            old_direct = old_class[0][3] if old_class is not None else (None, None)
            old_bases = old_class[0][0] if old_class is not None else None
            if (direct == old_direct and base_exprs == old_bases) or all(stage is not None for stage in direct):
                continue
            mro = head_mro((head_path, key))
            stages = list(direct)
            if mro is not None:
                for owner in mro[1:]:
                    if owner is object_base:
                        break
                    owner_path, owner_key = owner
                    owner_entries, _ = head_module(owner_path)
                    if owner_key not in owner_entries:
                        continue
                    inherited = owner_entries[owner_key][0][3]
                    for index, stage in enumerate(inherited):
                        if stages[index] is None and stage is not None:
                            stages[index] = stage
            metadata = {'constructor_stages': None if mro is None else stages}
            constructors = tuple(
                {**stage, **metadata} if stage is not None else None for stage in stages
            )
            if mro is None and not any(constructors):
                constructors = (None, {**default_constructor_spec, **metadata})
            entries[key] = ((base_exprs, keywords, fields, constructors), members)
        return entries

    def _explicit_all(tree):
        if tree is None:
            return None

        exports = None
        exports_kind = None
        modeled_targets: set[ast.Name] = set()
        for node in tree.body:
            if isinstance(node, ast.Assign):
                targets = node.targets
            elif isinstance(node, (ast.AnnAssign, ast.AugAssign)) and node.value is not None:
                targets = (node.target,)
            else:
                continue
            all_targets = [target for target in targets if '__all__' in assigned_names(target)]
            if not all_targets:
                continue
            if len(targets) != 1 or any(not isinstance(target, ast.Name) for target in all_targets):
                return set()

            augment = isinstance(node, ast.AugAssign)
            literal_types = (ast.List, ast.Tuple)
            if augment:
                if exports is None or not isinstance(node.op, ast.Add):
                    return set()
                if exports_kind is ast.Tuple:
                    literal_types = (ast.Tuple,)
                elif exports_kind is not ast.List:
                    return set()
            if not isinstance(node.value, literal_types) or any(
                not isinstance(element, ast.Constant) or not isinstance(element.value, str)
                for element in node.value.elts
            ):
                return set()

            modeled_targets.update(all_targets)
            names = {element.value for element in node.value.elts}
            if augment:
                exports.update(names)
            else:
                exports = names
                exports_kind = type(node.value)

        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and type(node.value) is str and node.value == '__all__':
                return set()
            if isinstance(node, ast.Name) and node.id == '__all__' and node not in modeled_targets:
                return set()
            if isinstance(node, ast.alias) and ((node.asname or node.name) == '__all__' or node.name == '*'):
                return set()
            if (
                (isinstance(node, ast.Attribute) and node.attr == '__all__')
                or (isinstance(node, ast.keyword) and node.arg == '__all__')
            ):
                return set()
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id in {'setattr', 'delattr'}
                and len(node.args) >= 2
                and isinstance(node.args[1], ast.Constant)
                and node.args[1].value == '__all__'
            ):
                return set()
            if (
                isinstance(node, ast.Subscript)
                and isinstance(node.value, ast.Call)
                and isinstance(node.value.func, ast.Name)
                and node.value.func.id in {'globals', 'vars'}
                and isinstance(node.slice, ast.Constant)
                and node.slice.value == '__all__'
            ):
                return set()
        return exports

    def _classes(node: ast.AST, prefix: str = ''):
        if isinstance(node, ast.ClassDef):
            qual = prefix + node.name
            yield qual, node
            prefix = qual + '.'
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            prefix += node.name + '.<locals>.'
        for child in ast.iter_child_nodes(node):
            yield from _classes(child, prefix)

    head_init_classes: list[str] = []
    removed_init_classes: set[str] = set()
    head_new_classes: list[str] = []
    removed_new_classes: set[str] = set()
    head_new_skips_init_classes: set[str] = set()
    base_list_changed_classes: set[str] = set()
    callable_files: dict[str, set[str]] = {}
    callable_specs: dict[str, dict] = {}
    symbol_files: dict[str, set[str]] = {}
    module_exports: dict[str, set[str]] = {}
    wildcard_exports: dict[str, list[str]] = {}
    file_modules: dict[str, str] = {}
    owner_members: dict[str, set[str]] = {}
    instance_members: dict[str, set[str]] = {}
    changed_modules: set[str] = set()
    for name in changed_files:
        if not name.endswith('.py') or _is_test(name):
            continue
        head_path = _safe_file(head_tree, name)
        if not head_path.is_file():
            continue
        base_path = _safe_file(base_tree, name)
        try:
            head_ast = ast.parse(head_path.read_bytes(), filename=str(head_path))
            base_ast = (ast.parse(base_path.read_bytes(), filename=str(base_path))
                        if base_path.is_file() else None)
        except (OSError, SyntaxError, UnicodeError):
            continue
        for qual, class_node in _classes(head_ast):
            owner = f'{name}|{qual}'
            methods = {
                member.name: member for member in class_node.body
                if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef))
            }
            if '__init__' in methods:
                head_init_classes.append(owner)
            if '__new__' in methods:
                head_new_classes.append(owner)
                head_new_skips_init_classes.discard(owner)
                if _new_always_skips_init(methods['__new__']):
                    head_new_skips_init_classes.add(owner)
        relative_path = PurePosixPath(name)
        relative_name = relative_path.as_posix()
        parts = relative_path.with_suffix('').parts
        module_parts = parts[:-1] if parts[-1] == '__init__' else parts
        module_name = '.'.join(module_parts)
        file_modules[relative_name] = module_name
        if module_parts:
            changed_modules.add(module_name)
            module_exports.setdefault(module_name, set())
            for symbol in {module_name, module_parts[-1]}:
                symbol_files.setdefault(symbol, set()).add(relative_name)
        head_signatures = signatures(head_ast)
        base_signatures = signatures(base_ast) if base_ast is not None else {}
        for scope, kind, symbol in base_signatures:
            if (
                kind == 'function' and symbol == '__init__' and scope and scope[-1][0] == 'class'
                and (scope, kind, symbol) not in head_signatures
            ):
                qual = '.'.join(
                    name + '.<locals>' if scope_kind == 'function' else name
                    for scope_kind, name in scope
                )
                removed_init_classes.add(f'{relative_name}|{qual}')
        for key, (signature, members) in head_signatures.items():
            scope, kind, symbol = key
            base_entry = base_signatures.get(key)
            if kind == 'class' and base_entry is not None and (
                signature[0] != base_entry[0][0] or signature[1] != base_entry[0][1]
            ):
                qual = '.'.join([
                    name + '.<locals>' if scope_kind == 'function' else name
                    for scope_kind, name in scope
                ] + [symbol])
                base_list_changed_classes.add(f'{relative_name}|{qual}')
            if base_entry is None or signature != base_entry[0]:
                for changed_symbol in {symbol, *members}:
                    symbol_files.setdefault(changed_symbol, set()).add(relative_name)
                if not scope and module_parts:
                    module_exports[module_name].add(symbol)
                if not all(scope_kind == 'class' for scope_kind, _ in scope):
                    continue
                owner_qualname = '.'.join(name for _, name in scope) or '<module>'
                member_map = instance_members if kind == 'class_attr' else owner_members
                member_map.setdefault(f'{relative_name}|{owner_qualname}', set()).add(symbol)
                if kind in {'function', 'class'}:
                    qualified_name = '.'.join([name for _, name in scope] + [symbol])
                    head_new = head_init = None
                    if kind == 'function':
                        head_spec = signature
                        base_spec = base_entry[0] if base_entry is not None else None
                    else:
                        head_new, head_init = signature[3]
                        base_new, base_init = base_entry[0][3] if base_entry is not None else (None, None)
                        head_spec = head_init or head_new or default_constructor_spec
                        if base_entry is None:
                            base_spec = None
                        elif head_init is not None and base_init is None:
                            base_spec = default_constructor_spec
                        else:
                            base_spec = base_init or base_new or default_constructor_spec
                    spec_entry = {'head': head_spec, 'base': base_spec}
                    if kind == 'class':
                        spec_entry.update(head_new=head_new, head_init=head_init)
                    entries = {qualified_name: spec_entry}
                    if kind == 'function' and scope and symbol in ('__new__', '__init__'):
                        class_key = (scope[:-1], 'class', scope[-1][1])
                        class_entry = head_signatures.get(class_key)
                        if class_entry is not None:
                            head_new, head_init = class_entry[0][3]
                            spec_entry.update(head_new=head_new, head_init=head_init)
                        base_class_entry = base_signatures.get(class_key)
                        class_base_spec = None
                        if base_class_entry is not None:
                            base_new, base_init = base_class_entry[0][3]
                            class_base_spec = (
                                default_constructor_spec if head_init is not None and base_init is None
                                else base_init or base_new or default_constructor_spec
                            )
                        entries[owner_qualname] = {
                            'head': head_init or head_new or default_constructor_spec,
                            'head_new': head_new,
                            'head_init': head_init,
                            'base': class_base_spec,
                        }
                    for name, entry in entries.items():
                        lookup_names = (name, f'{module_name}.{name}') if module_parts else (name,)
                        for lookup_name in lookup_names:
                            files = callable_files.setdefault(lookup_name, set())
                            files.add(relative_name)
                            if len(files) == 1:
                                callable_specs[lookup_name] = entry
                            else:
                                callable_specs.pop(lookup_name, None)
                        symbol_files.setdefault(name, set()).add(relative_name)
        for signature in base_signatures.keys() - head_signatures.keys():
            scope, kind, symbol = signature
            if kind == 'function' and symbol == '__new__' and scope and scope[-1][0] == 'class':
                qual = '.'.join(
                    part if scope_kind == 'class' else part + '.<locals>'
                    for scope_kind, part in scope
                )
                removed_new_classes.add(f'{relative_name}|{qual}')

        unconditional = _unconditional_module_bindings(head_ast)
        module_owner = f'{relative_name}|<module>'
        if module_owner in owner_members:
            owner_members[module_owner] &= unconditional

        if module_parts:
            module_exports[module_name] &= unconditional
            changed_exports = module_exports[module_name]
            head_all = _explicit_all(head_ast)
            if head_all is None:
                wildcard_exports[module_name] = sorted(
                    symbol for symbol in (changed_exports & unconditional)
                    if not symbol.startswith('_')
                )
            elif not head_all.issubset(unconditional):
                wildcard_exports[module_name] = []
            else:
                base_all = _explicit_all(base_ast)
                added_exports = head_all - (base_all or set())
                wildcard_exports[module_name] = sorted(
                    (changed_exports & head_all) | {
                        symbol for scope, _, symbol in head_signatures
                        if not scope and symbol in added_exports
                    }
                )
    return {
        'wildcard_exports': dict(sorted(wildcard_exports.items())),
        'callables': sorted(callable_files),
        'callable_specs': dict(sorted(callable_specs.items())),
        'symbols': sorted(symbol_files),
        'changed_modules': sorted(changed_modules),
        'file_modules': dict(sorted(file_modules.items())),
        'module_exports': {name: sorted(names) for name, names in sorted(module_exports.items())},
        'owner_members': {owner: sorted(names) for owner, names in sorted(owner_members.items())},
        'head_init_classes': sorted(head_init_classes),
        'removed_init_classes': sorted(removed_init_classes),
        'head_new_classes': sorted(head_new_classes),
        'removed_new_classes': sorted(removed_new_classes),
        'head_new_skips_init_classes': sorted(head_new_skips_init_classes),
        'base_list_changed_classes': sorted(base_list_changed_classes),
        'instance_members': {
            owner: sorted(names) for owner, names in sorted(instance_members.items())
        },
        'symbol_files': {symbol: sorted(symbol_files[symbol]) for symbol in sorted(symbol_files)},
        'callable_files': {
            qualified_name: sorted(callable_files[qualified_name])
            for qualified_name in sorted(callable_files)
        },
    }


_INSPECT = r'''
import dis
import importlib.util
import inspect
import json
import linecache
import pathlib
import re
import sys
import traceback
import types
import unittest
import weakref

_MISSING_API_ERRORS = (TypeError, AttributeError, ImportError, ModuleNotFoundError, NameError)

methods, new_modules, empty_new_modules, allow_missing_api, changed_api = json.loads(sys.argv[1])
if isinstance(changed_api, dict):
    changed_callables = changed_api.get('callables', [])
    callable_files = changed_api.get('callable_files', {})
    callable_files = {name: set(paths) for name, paths in callable_files.items()}
    changed_modules_set = set(changed_api.get('changed_modules', ()))
    symbol_files = {k: set(v) for k, v in changed_api.get('symbol_files', {}).items()}
    module_exports = {k: set(v) for k, v in changed_api.get('module_exports', {}).items()}
    file_modules = changed_api.get('file_modules', {})
    owner_members = {k: set(v) for k, v in changed_api.get('owner_members', {}).items()}
    instance_members = {k: set(v) for k, v in changed_api.get('instance_members', {}).items()}
    head_init_classes = set(changed_api.get('head_init_classes', ()))
    removed_init_classes = set(changed_api.get('removed_init_classes', ()))
    head_new_classes = set(changed_api.get('head_new_classes', ()))
    removed_new_classes = set(changed_api.get('removed_new_classes', ()))
    head_new_skips_init_classes = set(changed_api.get('head_new_skips_init_classes', ()))
    base_list_changed_classes = set(changed_api.get('base_list_changed_classes', ()))
else:
    changed_callables = []
    callable_files = {}
    changed_modules_set = set()
    symbol_files = {}
    module_exports = {}
    file_modules = {}
    owner_members = {}
    instance_members = {}
    head_init_classes = set()
    removed_init_classes = set()
    head_new_classes = set()
    removed_new_classes = set()
    head_new_skips_init_classes = set()
    base_list_changed_classes = set()
callable_set = set(changed_callables)
new_modules_set = set(new_modules)
empty_new_modules_set = set(empty_new_modules)
_dumps = json.dumps
_os_open = os.open
from itertools import islice

_os_write = os.write
_os_close = os.close
_O_WRONLY = os.O_WRONLY
_O_TRUNC = os.O_TRUNC
_O_CREAT = os.O_CREAT
report = {'passed': [], 'failures': [], 'errors': []}
modules = {}
_calls_by_site = {}
_CALL_ARG_MISSING = getattr(getattr(sys, 'monitoring', None), 'MISSING', object())
sys.path.insert(0, str(pathlib.Path.cwd()))


_TYPE_DICT = type.__dict__['__dict__']
_TYPE_MRO = type.__dict__['__mro__']
_TYPE_MODULE = type.__dict__['__module__']
_TYPE_QUALNAME = type.__dict__['__qualname__']
_TYPE_NAME = type.__dict__['__name__']


def _static_class_attr(cls, name, default=None):
    for base in _TYPE_MRO.__get__(cls):
        ns = _TYPE_DICT.__get__(base)
        if name in ns:
            return ns[name]
    return default


def _static_attr(obj, name, default=None):
    if issubclass(type(obj), type):
        return _static_class_attr(obj, name, default)
    cls = type(obj)
    cls_val = _static_class_attr(cls, name, _CALL_ARG_MISSING)
    if cls_val is not _CALL_ARG_MISSING:
        if type(cls_val) is types.MemberDescriptorType:
            try:
                return cls_val.__get__(obj, cls)
            except AttributeError:
                return default
        cls_val_type = type(cls_val)
        if (
            _static_class_attr(cls_val_type, '__set__', _CALL_ARG_MISSING) is not _CALL_ARG_MISSING
            or _static_class_attr(cls_val_type, '__delete__', _CALL_ARG_MISSING) is not _CALL_ARG_MISSING
        ):
            return cls_val
    dict_desc = _static_class_attr(cls, '__dict__', None)
    if type(dict_desc) is types.GetSetDescriptorType:
        try:
            inst_dict = dict_desc.__get__(obj, cls)
        except AttributeError:
            inst_dict = None
        if isinstance(inst_dict, dict) and dict.__contains__(inst_dict, name):
            return dict.__getitem__(inst_dict, name)
    elif (
        cls_val is _CALL_ARG_MISSING
        or _static_class_attr(type(cls_val), '__get__', _CALL_ARG_MISSING) is _CALL_ARG_MISSING
    ):
        try:
            return object.__getattribute__(obj, name)
        except AttributeError:
            pass
    return default if cls_val is _CALL_ARG_MISSING else cls_val


_SAFE_CTOR_TYPES = (
    types.FunctionType,
    types.BuiltinFunctionType,
    types.MethodWrapperType,
    types.WrapperDescriptorType,
    types.MethodDescriptorType,
    types.ClassMethodDescriptorType,
)


def _safe_ctor_meta(obj):
    if type(obj) not in _SAFE_CTOR_TYPES:
        return None, None, None
    metadata = []
    for name in ('__qualname__', '__name__', '__module__'):
        try:
            value = object.__getattribute__(obj, name)
        except AttributeError:
            value = None
        metadata.append(value if type(value) is str else None)
    return tuple(metadata)


def _static_ctor(cls, name, default):
    ctor = _static_class_attr(cls, name, default)
    if type(ctor) in (staticmethod, classmethod):
        return ctor.__func__
    return ctor


def _record_call(code, offset, callable_obj, arg0):
    is_type = issubclass(type(callable_obj), type)
    is_method = type(callable_obj) is types.MethodType
    func = callable_obj.__func__ if is_method else callable_obj
    if type(func) in (staticmethod, classmethod):
        origin = func.__func__
    elif type(func) is property:
        origin = func.fget
    else:
        origin = func

    func_file = None
    if is_type:
        func_module = _TYPE_MODULE.__get__(origin)
        func_qualname = _TYPE_QUALNAME.__get__(origin)
        func_name = _TYPE_NAME.__get__(origin)
    elif type(origin) is types.FunctionType:
        func_module = getattr(origin, '__module__', None)
        func_qualname = getattr(origin, '__qualname__', None)
        func_name = getattr(origin, '__name__', None)
        func_file = getattr(getattr(origin, '__code__', None), 'co_filename', None)
    else:
        func_module = func_qualname = func_name = None

    arg0_is_missing = arg0 is _CALL_ARG_MISSING
    arg0_is_type = not arg0_is_missing and issubclass(type(arg0), type)
    arg0_matches_attr = (
        not arg0_is_missing and not arg0_is_type and type(func_name) is str
        and _static_class_attr(type(arg0), func_name, _CALL_ARG_MISSING) is func
    )
    _calls_by_site[(code, offset)] = {
        'is_type': is_type,
        'is_method': is_method,
        'target_ref': weakref.ref(callable_obj) if is_type else None,
        'func_module': func_module if type(func_module) is str else None,
        'func_qualname': func_qualname if type(func_qualname) is str else None,
        'func_name': func_name if type(func_name) is str else None,
        'func_file': func_file if type(func_file) is str else None,
        'arg0_is_missing': arg0_is_missing,
        'arg0_is_type': arg0_is_type,
        'arg0_id': None if arg0_is_missing else id(arg0),
        'arg0_matches_attr': arg0_matches_attr,
    }


_executed_import_spans = set()
_monitored_module_codes = []
_star_complete_offsets = {}


def _record_module_start(code, offset):
    if code.co_name == '<module>':
        if code not in _star_complete_offsets:
            complete = {}
            instructions = list(dis.get_instructions(code))
            for idx, ins in enumerate(instructions):
                if (
                    ((ins.opname == 'CALL_INTRINSIC_1' and ins.arg == 2)
                     or ins.opname == 'IMPORT_STAR')
                    and idx + 1 < len(instructions)
                ):
                    pos = next(islice(code.co_positions(), ins.offset // 2, None), None)
                    if pos is not None:
                        complete[instructions[idx + 1].offset] = pos
            _star_complete_offsets[code] = complete
        if _star_complete_offsets[code]:
            _monitored_module_codes.append(code)
            sys.monitoring.set_local_events(_mon_tool, code, sys.monitoring.events.INSTRUCTION)


def _record_instruction(code, offset):
    pos = _star_complete_offsets.get(code, {}).get(offset)
    if pos is not None:
        _executed_import_spans.add((code.co_filename, pos))


def _rel_posix(filename):
    if not isinstance(filename, str) or not filename or filename.startswith('<'):
        return None
    try:
        root = pathlib.Path.cwd().resolve()
        return pathlib.Path(filename).resolve().relative_to(root).as_posix()
    except (OSError, RuntimeError, ValueError):
        return None


def _is_expected_file(filename, expected_files):
    relative = _rel_posix(filename)
    return relative is not None and relative in expected_files


def _owner_has_changed_member(obj, missing):
    def _class_owner(cls):
        mod_name = _TYPE_MODULE.__get__(cls)
        mod = sys.modules.get(mod_name) if type(mod_name) is str else None
        rel = _rel_posix(inspect.getattr_static(mod, '__file__', None))
        qual = _TYPE_QUALNAME.__get__(cls)
        return rel + '|' + qual if rel is not None and isinstance(qual, str) else None

    if type(obj) is super:
        self_cls = obj.__self_class__
        this_cls = obj.__thisclass__
        if not issubclass(type(self_cls), type) or not issubclass(type(this_cls), type):
            return False
        mro = _TYPE_MRO.__get__(self_cls)
        try:
            start = mro.index(this_cls) + 1
        except ValueError:
            return False
        if any(_class_owner(base) in base_list_changed_classes for base in mro[:start]):
            return False
        bases = mro[start:]
        is_class = True
    elif type(obj) is types.ModuleType:
        rel = _rel_posix(inspect.getattr_static(obj, '__file__', None))
        return rel is not None and missing in owner_members.get(rel + '|<module>', set())
    else:
        is_class = issubclass(type(obj), type)
        cls = obj if is_class else type(obj)
        bases = _TYPE_MRO.__get__(cls)

    new_owner_skips_init = False
    if not is_class:
        for base in bases:
            owner = _class_owner(base)
            if owner in head_new_classes or (
                owner not in removed_new_classes and '__new__' in _TYPE_DICT.__get__(base)
            ):
                new_owner_skips_init = owner in head_new_skips_init_classes
                break

    init_owner = None
    for base in bases:
        owner = _class_owner(base)
        if not is_class and init_owner is None:
            defines_head_init = owner in head_init_classes or (
                owner not in removed_init_classes and '__init__' in _TYPE_DICT.__get__(base)
            )
            if defines_head_init:
                init_owner = base
        if owner is None:
            continue
        if missing in owner_members.get(owner, ()):
            return True
        if (
            not is_class and not new_owner_skips_init and base is init_owner
            and missing in instance_members.get(owner, ())
        ):
            return True
        if owner in base_list_changed_classes:
            break
    return False


def _corroborates_callable_origin(tb, subject, expected_files):
    if tb is None or not expected_files:
        return False

    last_tb = tb
    while last_tb.tb_next is not None:
        last_tb = last_tb.tb_next

    recorded = _calls_by_site.get((last_tb.tb_frame.f_code, last_tb.tb_lasti))
    if recorded is None or recorded['func_qualname'] is None:
        return False

    qual = recorded['func_qualname']
    qualified_match = subject == qual or subject.endswith('.' + qual)
    if recorded['is_type']:
        init_qual = qual + '.__init__'
        new_qual = qual + '.__new__'
        qualified_match = qualified_match or (
            subject == init_qual or subject.endswith('.' + init_qual)
            or subject == new_qual or subject.endswith('.' + new_qual)
        )
    if not qualified_match:
        return False

    if recorded['is_type'] and subject.endswith(('.__init__', '.__new__')):
        cls_obj = recorded['target_ref']() if recorded['target_ref'] else None
        if cls_obj is not None:
            ctor_name = '__init__' if subject.endswith('.__init__') else '__new__'
            ctor = _static_class_attr(cls_obj, ctor_name, None)
            if type(ctor) in (staticmethod, classmethod):
                ctor = ctor.__func__
            if type(ctor) is types.FunctionType:
                try:
                    source_file = inspect.getsourcefile(ctor)
                except (AttributeError, OSError, TypeError, ValueError):
                    source_file = None
                if source_file is not None:
                    return _is_expected_file(source_file, expected_files)
                module_name = ctor.__module__
                module = sys.modules.get(module_name) if type(module_name) is str else None
                return _is_expected_file(inspect.getattr_static(module, '__file__', None), expected_files)
    elif recorded['func_file'] is not None:
        return _is_expected_file(recorded['func_file'], expected_files)

    module = sys.modules.get(recorded['func_module']) if type(recorded['func_module']) is str else None
    return _is_expected_file(inspect.getattr_static(module, '__file__', None), expected_files)


def _failing_opname(tb):
    if tb is None:
        return None
    last_tb = tb
    while last_tb.tb_next is not None:
        last_tb = last_tb.tb_next
    try:
        return dis.opname[last_tb.tb_frame.f_code.co_code[last_tb.tb_lasti]]
    except (IndexError, TypeError):
        return None


wildcard_exports = {k: set(v) for k, v in changed_api.get('wildcard_exports', {}).items()}


def _file_star_imports_symbol(tb, symbol):
    import ast

    frame = tb.tb_frame
    filename = frame.f_code.co_filename
    try:
        with open(filename, 'rb') as source:
            tree = ast.parse(source.read(), filename=filename)
    except (OSError, SyntaxError, UnicodeError, ValueError):
        return False

    def _scope_may_invalidate(tree, symbol):
        def builtin_name(callee):
            if isinstance(callee, ast.Name):
                return callee.id
            if (
                isinstance(callee, ast.Attribute)
                and isinstance(callee.value, ast.Name)
                and callee.value.id in ('builtins', 'object')
            ):
                return callee.attr
            return None

        for node in ast.walk(tree):
            if isinstance(node, ast.Delete) and any(
                not isinstance(target, ast.Name) or target.id == symbol
                for target in node.targets
            ):
                return True
            if isinstance(node, ast.ExceptHandler) and node.name == symbol:
                return True
            if not isinstance(node, ast.Call):
                continue
            name = builtin_name(node.func)
            if name in ('globals', 'delattr', 'exec', 'eval'):
                return True
            if name == 'vars' and not node.args and not node.keywords:
                return True
            if isinstance(node.func, ast.Attribute) and node.func.attr in (
                'pop', 'popitem', 'clear', '__delitem__',
            ):
                receiver = node.func.value
                if isinstance(receiver, ast.Attribute) and (
                    receiver.attr == '__dict__'
                    or (receiver.attr == 'modules' and isinstance(receiver.value, ast.Name)
                        and receiver.value.id == 'sys')
                ):
                    return True
                if isinstance(receiver, ast.Call) and builtin_name(receiver.func) == 'globals':
                    return True
        return False

    if _scope_may_invalidate(tree, symbol):
        return False

    def star_imports(tree):
        for node in tree.body:
            if isinstance(node, ast.Raise):
                break
            if isinstance(node, ast.ImportFrom) and any(alias.name == '*' for alias in node.names):
                yield node

    def column(code, lasti):
        if lasti < 0:
            return None
        position = next(islice(code.co_positions(), lasti // 2, None), None)
        return None if position is None else position[2]

    def import_precedes(node, lineno, col):
        if col is None:
            return node.lineno < lineno
        return (node.end_lineno, node.end_col_offset) <= (lineno, col)

    module_positions = []
    if frame.f_code.co_name == '<module>':
        module_positions.append((tb.tb_lineno, column(frame.f_code, tb.tb_lasti)))
    else:
        caller = frame.f_back
        while caller is not None:
            code = caller.f_code
            if code.co_name == '<module>' and code.co_filename == filename:
                module_positions.append((caller.f_lineno, column(code, caller.f_lasti)))
            caller = caller.f_back

    for node in star_imports(tree):
        span = (node.lineno, node.end_lineno, node.col_offset, node.end_col_offset)
        if (filename, span) not in _executed_import_spans:
            continue
        if not all(import_precedes(node, lineno, col) for lineno, col in module_positions):
            continue
        target_mod = node.module
        if node.level:
            pkg = frame.f_globals.get('__package__')
            if not isinstance(pkg, str) or not pkg:
                continue
            try:
                target_mod = importlib.util.resolve_name('.' * node.level + (node.module or ''), pkg)
            except (ImportError, ValueError):
                continue
        if not isinstance(target_mod, str) or symbol not in wildcard_exports.get(target_mod, set()):
            continue
        module = sys.modules.get(target_mod)
        if not isinstance(module, types.ModuleType):
            continue
        return True
    return False


def _head_resolves_type_error(msg, spec_entry):
    if spec_entry is None:
        return False

    head = spec_entry.get('head')
    constructor = re.match(r"(?:\S+\.)?__(new|init)__\(\)\s", msg)
    if constructor:
        constructor_head = spec_entry.get(f'head_{constructor.group(1)}')
        if constructor_head is not None:
            head = constructor_head
    if head is None:
        return False

    def accepts_keyword(name):
        return head['kwarg'] or name in head['args'] or name in head['kwonly']

    match = re.search(r"\(\)\s+got an unexpected keyword argument '([^']+)'$", msg)
    if match:
        return accepts_keyword(match.group(1))
    match = re.search(r"\(\)\s+got some positional-only arguments passed as keyword arguments: (.+)$", msg)
    if match:
        names = re.findall(r"'([^']+)'", match.group(1))
        return bool(names) and all(accepts_keyword(name) and name not in head['posonly'] for name in names)
    if re.search(r"\(\)\s+takes no arguments$", msg):
        return (
            head['vararg'] or head['max_pos'] is None or head['max_pos'] > 1
            or bool(head['kwonly']) or head['kwarg']
        )
    match = re.search(
        r"\(\)\s+takes (?:from \d+ to \d+|\d+) .*positional arguments? but (\d+) (?:was|were) given\b",
        msg,
    )
    if match:
        given = int(match.group(1))
        return head['vararg'] or head['max_pos'] is None or given <= head['max_pos']
    if re.search(r"\(\)\s+got multiple values for argument '[^']+'$", msg):
        return True
    if re.search(r"\(\)\s+missing \d+ required positional arguments?\b", msg):
        return True
    match = re.search(r"\(\)\s+missing \d+ required keyword-only arguments?: (.+)$", msg)
    if match:
        names = re.findall(r"'([^']+)'", match.group(1))
        return bool(names) and all(name not in head['required_kwonly'] for name in names)
    return bool(
        re.match(r"^\s*Can't instantiate abstract class [^\W\d][\w.]*\b", msg)
        or re.match(r"^\s*'[^\W\d][\w.]*' object is not callable\b", msg)
    )


def _head_signature_from_spec(head):
    parameter = inspect.Parameter
    all_pos = head['posonly'] + head['args']
    required_pos = len(all_pos) - head['pos_defaults_count']
    posonly_count = len(head['posonly'])
    params = []
    for index, name in enumerate(all_pos):
        kind = parameter.POSITIONAL_ONLY if index < posonly_count else parameter.POSITIONAL_OR_KEYWORD
        default = parameter.empty if index < required_pos else None
        params.append(parameter(name, kind, default=default))

    # Variadic names are synthetic because the spec records only their presence.
    used_names = set(all_pos + head['kwonly'])
    vararg_name = '_args'
    while vararg_name in used_names:
        vararg_name += '_'
    if head['vararg']:
        params.append(parameter(vararg_name, parameter.VAR_POSITIONAL))
    for name in head['kwonly']:
        default = parameter.empty if name in head['required_kwonly'] else None
        params.append(parameter(name, parameter.KEYWORD_ONLY, default=default))
    if head['kwarg']:
        kwarg_name = '_kwargs'
        while kwarg_name in used_names:
            kwarg_name += '_'
        params.append(parameter(kwarg_name, parameter.VAR_KEYWORD))
    return inspect.Signature(params)


def _complete_call_binds_head(tb, spec_entry):
    import ast
    from itertools import islice

    if tb is None:
        return False
    last_tb = tb
    while last_tb.tb_next is not None:
        last_tb = last_tb.tb_next
    frame = last_tb.tb_frame
    code = frame.f_code
    filename = code.co_filename
    try:
        with open(filename, 'rb') as source:
            tree = ast.parse(source.read(), filename=filename)
    except (OSError, SyntaxError, UnicodeError, ValueError):
        return False

    if last_tb.tb_lasti < 0:
        return False
    instruction_index = last_tb.tb_lasti // 2
    position = next(islice(code.co_positions(), instruction_index, None), None)
    if position is None:
        return False
    lineno, end_lineno, col, end_col = position
    calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)]
    if None in position:
        line_calls = {
            node for node in calls if node.lineno <= last_tb.tb_lineno <= node.end_lineno
        }
        nested_calls = {
            child for node in line_calls for child in ast.walk(node)
            if child is not node and child in line_calls
        }
        candidates = list(line_calls - nested_calls)
    else:
        candidates = [
            node for node in calls
            if (node.lineno, node.col_offset, node.end_lineno, node.end_col_offset)
            == (lineno, col, end_lineno, end_col)
        ]
    if len(candidates) != 1:
        return False
    call = candidates[0]

    unresolved = object()

    def resolve_name(node):
        return frame.f_locals.get(node.id, frame.f_globals.get(node.id, unresolved))

    def resolve_receiver(node):
        if isinstance(node, ast.Name):
            return resolve_name(node)
        if isinstance(node, ast.Attribute):
            parent = resolve_receiver(node.value)
            if parent is not unresolved:
                return _static_attr(parent, node.attr, unresolved)
        return unresolved

    recorded = _calls_by_site.get((code, last_tb.tb_lasti))
    head = spec_entry['head']
    is_constructor = recorded is not None and recorded['is_type']
    implicit_self = int(is_constructor or (recorded is not None and recorded['is_method']))
    if not implicit_self and head.get('has_self') and isinstance(call.func, ast.Attribute):
        if recorded is None or not recorded['arg0_is_missing']:
            receiver = resolve_receiver(call.func.value)
            if receiver is not unresolved:
                implicit_self = int(not issubclass(type(receiver), type))
            elif recorded is None:
                return False
            elif not call.args:
                implicit_self = 1
            else:
                first_arg = resolve_receiver(call.args[0])
                # For an unbound call, arg0 can itself be an explicit argument.
                # Require evidence that it is the receiver before adding a slot.
                if (
                    first_arg is unresolved or id(first_arg) == recorded['arg0_id']
                    or recorded['arg0_is_type'] or call.func.attr != recorded['func_name']
                    or not recorded['arg0_matches_attr']
                ):
                    return False
                implicit_self = 1

    placeholder = object()
    pos_args = [placeholder] * implicit_self
    for arg in call.args:
        if not isinstance(arg, ast.Starred):
            pos_args.append(placeholder)
            continue
        value = arg.value
        if isinstance(value, (ast.Tuple, ast.List)):
            if any(isinstance(element, ast.Starred) for element in value.elts):
                return False
            count = len(value.elts)
        elif isinstance(value, ast.Name):
            sequence = resolve_name(value)
            if type(sequence) not in (tuple, list):
                return False
            count = len(sequence)
        else:
            return False
        pos_args.extend([placeholder] * count)

    kw_args = {}
    for kw in call.keywords:
        value = kw.value
        if kw.arg is not None:
            keys = [kw.arg]
        elif isinstance(value, ast.Dict):
            if any(not isinstance(key, ast.Constant) or type(key.value) is not str
                   for key in value.keys):
                return False
            keys = dict.fromkeys(key.value for key in value.keys)
        elif (isinstance(value, ast.Call) and isinstance(value.func, ast.Name)
              and value.func.id == 'dict' and not value.args):
            if (frame.f_locals.get('dict', frame.f_globals.get('dict', frame.f_builtins.get('dict')))
                    is not dict or any(item.arg is None for item in value.keywords)):
                return False
            keys = [item.arg for item in value.keywords]
        elif isinstance(value, ast.Name):
            mapping = resolve_name(value)
            if type(mapping) is not dict or any(type(key) is not str for key in mapping):
                return False
            keys = mapping
        else:
            return False
        for key in keys:
            if key in kw_args:
                return False
            kw_args[key] = placeholder

    stages = (head,)
    if is_constructor:
        head_new = spec_entry.get('head_new')
        head_init = spec_entry.get('head_init')
        constructors = tuple(stage for stage in (head_new, head_init) if stage is not None)
        stages = constructors or stages
        for stage in (*constructors, head):
            if 'constructor_stages' in stage:
                stages = stage['constructor_stages']
                if stages is None:
                    return False
                break
        if head_new is not None and head_new.get('always_skips_init') is True:
            stages = (head_new,)
    try:
        for stage in stages:
            if stage is not None:
                _head_signature_from_spec(stage).bind(*pos_args, **kw_args)
        for signature in spec_entry.get('extra_signatures', ()):
            signature.bind(*pos_args, **kw_args)
    except TypeError:
        return False
    return True


def error(label, info):
    exc = info[1]
    msg = str(exc)
    missing = getattr(exc, 'name', None)
    import_match = None
    import_module = None
    if isinstance(exc, ImportError):
        if isinstance(missing, str):
            import_module = missing
        if not isinstance(exc, ModuleNotFoundError):
            import_match = re.match(r"^cannot import name '([^']+)' from '([^']+)'", msg)
            if import_match is not None:
                import_module = import_match.group(2)
    is_new_module_import = False
    if isinstance(exc, ImportError) and _failing_opname(info[2]) in ('IMPORT_NAME', 'IMPORT_FROM'):
        if isinstance(exc, ModuleNotFoundError):
            is_new_module_import = isinstance(missing, str) and missing in new_modules_set
        else:
            is_new_module_import = (
                import_match is not None
                and missing == import_match.group(2)
                and import_match.group(2) in new_modules_set
            )
    is_dummy_module_import = import_module in empty_new_modules_set
    is_missing_api_error = False
    if (allow_missing_api and isinstance(exc, _MISSING_API_ERRORS)
            and not is_dummy_module_import):
        if isinstance(exc, TypeError):
            m = (
                re.match(
                    r"^\s*([^\W\d][\w.]*)\(\)\s+"
                    r"(?:got an unexpected keyword argument|missing \d+ required"
                    r"|got multiple values for argument"
                    r"|takes (?:from \d+ to \d+|\d+) .*positional arguments?"
                    r"|got some positional-only arguments passed as keyword arguments"
                    r"|takes no arguments)",
                    msg,
                )
                or re.match(r"^\s*Can't instantiate abstract class ([^\W\d][\w.]*)\b", msg)
                or re.match(r"^\s*'([^\W\d][\w.]*)' object is not callable\b", msg)
            )
            subject = m.group(1) if m else None
            callable_specs = changed_api.get('callable_specs', {})
            spec_entry = callable_specs.get(subject)
            origin_matches = False
            last_tb = info[2]
            if subject is not None and last_tb is not None:
                while last_tb.tb_next is not None:
                    last_tb = last_tb.tb_next
                site = (last_tb.tb_frame.f_code, last_tb.tb_lasti)
                recorded = _calls_by_site.get(site)
                raw_target = None
                if recorded is not None and recorded['is_type']:
                    target_ref = recorded['target_ref']
                    raw_target = target_ref() if target_ref is not None else None
                if raw_target is not None:
                    init = _static_ctor(raw_target, '__init__', object.__init__)
                    new = _static_ctor(raw_target, '__new__', object.__new__)
                    target_module = _TYPE_MODULE.__get__(raw_target)
                    target_qualname = _TYPE_QUALNAME.__get__(raw_target)
                    target_name = _TYPE_NAME.__get__(raw_target)
                if raw_target is not None and any(
                    subject in _safe_ctor_meta(constructor)[:2]
                    for constructor in (init, new)
                ):
                    module = sys.modules.get(target_module)
                    filename = getattr(module, '__file__', None)
                    if isinstance(filename, str):
                        rel = _rel_posix(filename)
                        for class_subject in (target_qualname, target_name):
                            if (
                                class_subject in callable_set
                                and rel in callable_files.get(class_subject, set())
                                and class_subject in callable_specs
                            ):
                                spec_entry = callable_specs[class_subject]
                                origin_matches = True
                                break
                    if not origin_matches and subject in callable_set and spec_entry is not None:
                        for constructor, other, default_other in (
                            (init, new, object.__new__),
                            (new, init, object.__init__),
                        ):
                            ctor_qualname, ctor_name, ctor_module = _safe_ctor_meta(constructor)
                            if subject not in (ctor_qualname, ctor_name):
                                continue
                            ctor_mod = sys.modules.get(ctor_module)
                            ctor_file = getattr(ctor_mod, '__file__', None)
                            ctor_rel = _rel_posix(ctor_file) if isinstance(ctor_file, str) else None
                            if ctor_rel not in callable_files.get(subject, set()):
                                continue
                            if constructor is new and spec_entry['head'].get('always_skips_init'):
                                origin_matches = True
                                break
                            if other is not default_other:
                                if type(other) not in _SAFE_CTOR_TYPES:
                                    continue
                                other_name, _, other_module = _safe_ctor_meta(other)
                                if other_name in callable_specs:
                                    other_mod = sys.modules.get(other_module)
                                    other_file = getattr(other_mod, '__file__', None)
                                    other_rel = _rel_posix(other_file)
                                    if (
                                        other_rel not in callable_files.get(other_name, set())
                                        or not _complete_call_binds_head(info[2], callable_specs[other_name])
                                    ):
                                        continue
                                else:
                                    import inspect

                                    try:
                                        other_signature = inspect.signature(other)
                                    except Exception:
                                        continue
                                    spec_entry = dict(spec_entry, extra_signatures=(other_signature,))
                            origin_matches = True
                            break
                elif subject in callable_set:
                    origin_matches = _corroborates_callable_origin(
                        info[2], subject, callable_files.get(subject, set())
                    )
            is_missing_api_error = (
                origin_matches
                and _head_resolves_type_error(msg, spec_entry)
                and _complete_call_binds_head(info[2], spec_entry)
            )
        elif isinstance(exc, ModuleNotFoundError):
            is_missing_api_error = (
                isinstance(missing, str)
                and _failing_opname(info[2]) in ('IMPORT_NAME', 'IMPORT_FROM')
                and (missing in new_modules_set or missing in changed_modules_set)
            )
        elif isinstance(exc, ImportError):
            is_missing_api_error = (
                isinstance(missing, str)
                and import_match is not None
                and missing == import_match.group(2)
                and _failing_opname(info[2]) in ('IMPORT_FROM', 'IMPORT_NAME')
                and import_match.group(1) in module_exports.get(import_match.group(2), set())
            )
        elif isinstance(exc, AttributeError):
            obj = getattr(exc, 'obj', None)
            is_missing_api_error = (
                isinstance(missing, str)
                and obj is not None
                and _failing_opname(info[2]) in ('LOAD_ATTR', 'LOAD_METHOD', 'LOAD_SUPER_ATTR')
                and _owner_has_changed_member(obj, missing)
            )
        elif isinstance(exc, NameError):
            if (
                isinstance(missing, str)
                and re.fullmatch(r"name '" + re.escape(missing) + r"' is not defined", msg) is not None
                and _failing_opname(info[2]) in ('LOAD_GLOBAL', 'LOAD_NAME', 'LOAD_DEREF', 'LOAD_FAST')
            ):
                last_tb = info[2]
                while last_tb.tb_next is not None:
                    last_tb = last_tb.tb_next
                rel = _rel_posix(last_tb.tb_frame.f_code.co_filename)
                mod_name = file_modules.get(rel)
                is_missing_api_error = (
                    (mod_name is not None and missing in module_exports.get(mod_name, set()))
                    or _file_star_imports_symbol(last_tb, missing)
                )
    report['errors'].append({
        'test': label,
        'is_new_module_import': bool(is_new_module_import),
        'is_missing_api_error': bool(is_missing_api_error),
        'tail': ''.join(traceback.format_exception(*info))[-12000:]})

def _run_test(filename, qualname):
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

_mon_tool = next((tid for tid in range(1, 6) if sys.monitoring.get_tool(tid) is None), None)
if _mon_tool is None:
    raise RuntimeError('No free sys.monitoring tool ID')
sys.monitoring.use_tool_id(_mon_tool, 'sov_qa')
try:
    sys.monitoring.register_callback(_mon_tool, sys.monitoring.events.CALL, _record_call)
    sys.monitoring.register_callback(_mon_tool, sys.monitoring.events.PY_START, _record_module_start)
    sys.monitoring.register_callback(_mon_tool, sys.monitoring.events.INSTRUCTION, _record_instruction)
    sys.monitoring.set_events(_mon_tool, sys.monitoring.events.CALL | sys.monitoring.events.PY_START)
    for filename, qualname in methods:
        _calls_by_site.clear()
        _run_test(filename, qualname)
finally:
    for code in _monitored_module_codes:
        sys.monitoring.set_local_events(_mon_tool, code, 0)
    sys.monitoring.set_events(_mon_tool, 0)
    sys.monitoring.register_callback(_mon_tool, sys.monitoring.events.CALL, None)
    sys.monitoring.register_callback(_mon_tool, sys.monitoring.events.PY_START, None)
    sys.monitoring.register_callback(_mon_tool, sys.monitoring.events.INSTRUCTION, None)
    sys.monitoring.free_tool_id(_mon_tool)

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


def _inspect(methods, new_modules, tree, timeout_s, pass_env, empty_new_modules=(),
             *, allow_missing_api=True, changed_api_symbols=None):
    # Remove the private channel from the environment before importing tests.
    script = ("import os\n"
              "_sov_qa_inspect_out = os.environ.pop('SOV_QA_INSPECT_OUT')\n"
              + _INSPECT)
    with tempfile.TemporaryDirectory(prefix='sov-qa-inspect-') as directory:
        output = Path(directory) / 'verdict.json'
        inspection = _run(
            [sys.executable, '-c', script,
             json.dumps([methods, new_modules, empty_new_modules, allow_missing_api,
                         changed_api_symbols or {'callables': [], 'symbols': []}])],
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
                    passed, failures, errors = _inspect(
                        new_methods, [*new_modules, *sorted(ancestors)], base, timeout_s, pass_env,
                        empty_new_modules=empty_new_modules,
                        allow_missing_api=has_executable_prod_change,
                        changed_api_symbols=_changed_api_symbols(base, head, changed))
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
