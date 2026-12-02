import ast


_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_THREAD_NAMES = {'threading', 'Thread'}
_REFLECTIVE = {'locals', 'vars', 'globals', 'eval', 'exec', 'setattr', 'delattr'}


def _name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return _name(node.value) + '.' + node.attr
    return ''


def _named(node, name):
    return isinstance(node, ast.Name) and node.id == name


def _binds(node, name, parents):
    if isinstance(node, ast.Name):
        return node.id == name and isinstance(node.ctx, (ast.Store, ast.Del))
    if isinstance(node, ast.arg):
        return node.arg == name
    if isinstance(node, (*_FUNCTIONS, ast.ClassDef, ast.ExceptHandler,
                         ast.MatchAs, ast.MatchStar)):
        return node.name == name
    if isinstance(node, ast.MatchMapping):
        return node.rest == name
    if isinstance(node, (ast.Global, ast.Nonlocal)):
        return name in node.names
    if isinstance(node, ast.alias):
        bound = node.asname or (node.name.split('.')[0]
                               if isinstance(parents.get(node), ast.Import) else node.name)
        return bound == name or node.name == '*'
    return False


def _thread_import(node, parents, tree):
    if not isinstance(node, ast.alias):
        return None
    parent = parents.get(node)
    if parent not in tree.body:
        return None
    if (isinstance(parent, ast.Import) and node.name == 'threading'
            and node.asname in (None, 'threading')):
        return 'threading'
    if (isinstance(parent, ast.ImportFrom) and parent.level == 0
            and parent.module == 'threading' and node.name == 'Thread'
            and node.asname in (None, 'Thread')):
        return 'Thread'
    return None


def _call_statement(stmt):
    if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
        return stmt.value
    return None


def _empty_list(node):
    return isinstance(node, ast.List) and not node.elts


def _empty_pair(left, right, container):
    if _named(left, container) and _empty_list(right):
        return True
    return (isinstance(left, ast.Call) and _name(left.func) == 'len'
            and len(left.args) == 1 and not left.keywords
            and _named(left.args[0], container)
            and isinstance(right, ast.Constant)
            and type(right.value) is int and right.value == 0)


def _emptiness_assertion(stmt, container):
    if isinstance(stmt, ast.Assert):
        value = stmt.test
        if isinstance(value, ast.UnaryOp) and isinstance(value.op, ast.Not):
            return _named(value.operand, container)
        if (isinstance(value, ast.Compare) and len(value.ops) == 1
                and isinstance(value.ops[0], ast.Eq)):
            left, right = value.left, value.comparators[0]
            return (_empty_pair(left, right, container)
                    or _empty_pair(right, left, container))
        return False
    call = _call_statement(stmt)
    if call is None or call.keywords:
        return False
    if _name(call.func) == 'self.assertFalse' and len(call.args) == 1:
        return _named(call.args[0], container)
    if _name(call.func) == 'self.assertEqual' and len(call.args) == 2:
        left, right = call.args
        return (_empty_pair(left, right, container)
                or _empty_pair(right, left, container))
    return False


def _stopped_thread(stmt):
    value = None
    if (isinstance(stmt, ast.Assert) and isinstance(stmt.test, ast.UnaryOp)
            and isinstance(stmt.test.op, ast.Not)):
        value = stmt.test.operand
    else:
        call = _call_statement(stmt)
        if (call is not None and _name(call.func) == 'self.assertFalse'
                and len(call.args) == 1 and not call.keywords):
            value = call.args[0]
    if (isinstance(value, ast.Call) and not value.args and not value.keywords
            and isinstance(value.func, ast.Attribute) and value.func.attr == 'is_alive'
            and isinstance(value.func.value, ast.Name)):
        return value.func.value.id
    return None


def _join_kind(call):
    if not call.args and not call.keywords:
        return 'unlimited'
    if (len(call.args) == 1 and not isinstance(call.args[0], ast.Starred)
            and not call.keywords):
        return 'timed'
    if (not call.args and len(call.keywords) == 1
            and call.keywords[0].arg == 'timeout'):
        return 'timed'
    return None


def _scope_nodes(node):
    if isinstance(node, (*_FUNCTIONS, ast.ClassDef, ast.Lambda)):
        return
    yield node
    for child in ast.iter_child_nodes(node):
        yield from _scope_nodes(child)


def thread_collected_and_asserted(handler, tree, parents, resolved, ancestors):
    """Recognize joined threads whose collected exceptions are asserted empty."""
    if handler.type is not None:
        types = handler.type.elts if isinstance(handler.type, ast.Tuple) else [handler.type]
        if not any(isinstance(part, (ast.Name, ast.Attribute)) and resolved(part) in (
                'Exception', 'BaseException', 'AssertionError',
                'builtins.Exception', 'builtins.BaseException', 'builtins.AssertionError')
                for part in types):
            return False
    if not handler.name:
        return False
    scope = next((part for part in ancestors(handler)
                  if isinstance(part, _FUNCTIONS) and part.name.startswith('test')), None)
    worker = next((part for part in ancestors(handler) if isinstance(part, _FUNCTIONS)), None)
    owner = parents.get(handler)
    if (scope is None or worker is scope or not isinstance(worker, ast.FunctionDef)
            or worker not in scope.body or worker.decorator_list
            or not isinstance(owner, (ast.Try, ast.TryStar)) or owner not in worker.body):
        return False
    scope_nodes = list(ast.walk(scope))

    def binding_allowlisted(name, allowed):
        return not any(item is not scope and item is not allowed
                       and _binds(item, name, parents) for item in scope_nodes)

    if not binding_allowlisted(worker.name, worker):
        return False
    # Reject reflection and constructor replacement throughout the module.
    thread_imports = set()
    for item in ast.walk(tree):
        imported = _thread_import(item, parents, tree)
        if imported:
            thread_imports.add(imported)
        if isinstance(item, ast.alias) and item.asname is not None:
            parent = parents.get(item)
            if ((isinstance(parent, ast.Import) and item.name == 'threading')
                    or (isinstance(parent, ast.ImportFrom)
                        and parent.module == 'threading' and item.name == 'Thread')):
                return False
        if isinstance(item, (ast.Name, ast.Attribute, ast.Call)):
            reference = resolved(item)
            if (reference.split('.')[-1] in _REFLECTIVE | {'__dict__'}
                    or reference == 'sys.modules'
                    or isinstance(item, ast.Attribute) and item.attr == '__dict__'):
                return False
        if any(_binds(item, name, parents) and imported != name for name in _THREAD_NAMES):
            return False
        if isinstance(item, (ast.Attribute, ast.Subscript)):
            if isinstance(item.ctx, (ast.Store, ast.Del)) and any(
                    isinstance(part, ast.Name) and part.id in _THREAD_NAMES
                    for part in ast.walk(item.value)):
                return False
    for name in _THREAD_NAMES:
        if not binding_allowlisted(name, None):
            return False
    for item in scope_nodes:
        if not isinstance(item, ast.Name) or item.id not in _THREAD_NAMES:
            continue
        if item.id not in thread_imports or not isinstance(item.ctx, ast.Load):
            return False
        callee = item
        if item.id == 'threading':
            callee = parents.get(item)
            if not (isinstance(callee, ast.Attribute) and callee.value is item
                    and callee.attr == 'Thread' and isinstance(callee.ctx, ast.Load)):
                return False
        call = parents.get(callee)
        if not (isinstance(call, ast.Call) and call.func is callee):
            return False

    def records_exception(call):
        return (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                and isinstance(call.func.value, ast.Name) and call.func.attr == 'append'
                and len(call.args) == 1 and not call.keywords
                and _named(call.args[0], handler.name))

    collections = [stmt.value for stmt in handler.body
                   if isinstance(stmt, ast.Expr) and records_exception(stmt.value)]
    containers = {call.func.value.id for call in collections}
    if not containers:
        return False
    # Only direct constructors followed by direct start/join calls qualify.
    thread_names, started, joined = set(), set(), set()
    worker_references, thread_references = set(), set()
    thread_constructors, pending_timed = set(), set()
    completions = set()
    completion = None
    worker_index = scope.body.index(worker)
    for index, stmt in enumerate(scope.body):
        if any(isinstance(item, (ast.Return, ast.Raise)) for item in _scope_nodes(stmt)):
            break
        if index <= worker_index:
            continue
        if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
            value = stmt.value
            targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
            if (isinstance(value, ast.Call)
                    and _name(value.func) in ('threading.Thread', 'Thread')
                    and resolved(value.func) in ('threading.Thread', 'Thread')):
                thread_constructors.add(value)
                if (value.args
                        or len(worker.args.posonlyargs) + len(worker.args.args)
                        > len(worker.args.defaults)
                        or any(default is None for default in worker.args.kw_defaults)):
                    return False
                keywords = {kw.arg for kw in value.keywords}
                if (len(keywords) != len(value.keywords) or 'target' not in keywords
                        or not keywords <= {'target', 'daemon', 'name', 'args', 'kwargs'}):
                    return False
                for kw in value.keywords:
                    if kw.arg == 'target' and not _named(kw.value, worker.name):
                        return False
                    if kw.arg == 'daemon' and not (
                            isinstance(kw.value, ast.Constant) and type(kw.value.value) is bool):
                        return False
                    if kw.arg == 'args' and not (
                            isinstance(kw.value, (ast.Tuple, ast.List)) and not kw.value.elts):
                        return False
                    if kw.arg == 'kwargs' and not (
                            isinstance(kw.value, ast.Dict) and not kw.value.keys):
                        return False
                if len(targets) != 1 or not isinstance(targets[0], ast.Name):
                    return False
                if not binding_allowlisted(targets[0].id, targets[0]):
                    return False
                worker_references.update(kw.value for kw in value.keywords if kw.arg == 'target')
                thread_names.add(targets[0].id)
                thread_references.add(targets[0])
        stopped = _stopped_thread(stmt)
        if stopped in pending_timed:
            pending_timed.remove(stopped)
        call = _call_statement(stmt)
        if (call is not None and isinstance(call.func, ast.Attribute)
                and isinstance(call.func.value, ast.Name)
                and call.func.value.id in thread_names):
            name = call.func.value.id
            if call.func.attr == 'start' and not call.args and not call.keywords:
                if name in started:
                    return False
                started.add(name)
            elif call.func.attr == 'join':
                kind = _join_kind(call)
                if kind is None or name not in started:
                    return False
                joined.add(name)
                completion = index
                if kind == 'timed':
                    pending_timed.add(name)
        if thread_names and thread_names == started == joined and not pending_timed:
            completions.add(index)
    if not thread_names or not thread_names == started == joined or completion is None:
        return False
    protected = thread_names | containers | _THREAD_NAMES | {worker.name}
    for item in scope_nodes:
        if isinstance(item, ast.Name):
            parent = parents.get(item)
            if item.id == worker.name and item not in worker_references:
                return False
            if item.id in thread_names and item not in thread_references:
                call = parents.get(parent)
                if not (isinstance(item.ctx, ast.Load)
                        and isinstance(parent, ast.Attribute) and parent.value is item
                        and parent.attr in ('start', 'join', 'is_alive')
                        and isinstance(call, ast.Call) and call.func is parent):
                    return False
        if (isinstance(item, ast.Call)
                and (_name(item.func) in ('Thread', 'threading.Thread')
                     or resolved(item.func) == 'threading.Thread')
                and item not in thread_constructors):
            return False
        if isinstance(item, (ast.Attribute, ast.Subscript)):
            if isinstance(item.ctx, (ast.Store, ast.Del)):
                root = item.value
                while isinstance(root, (ast.Attribute, ast.Subscript)):
                    root = root.value
                if isinstance(root, ast.Name) and root.id in protected:
                    return False

    def references_allowlisted(container):
        initializers = []
        for stmt in scope.body[:worker_index]:
            if (isinstance(stmt, ast.Assign) and _empty_list(stmt.value)
                    and len(stmt.targets) == 1 and _named(stmt.targets[0], container)):
                initializers.append(stmt.targets[0])
        if len(initializers) != 1:
            return False
        allowed = {initializers[0]}
        allowed.update(call.func.value for call in collections
                       if _named(call.func.value, container))
        asserted = False
        for index, stmt in enumerate(scope.body):
            # A return or raise in the test can bypass its verification.
            if any(isinstance(item, (ast.Return, ast.Raise)) for item in _scope_nodes(stmt)):
                break
            if (index > completion and index in completions
                    and _emptiness_assertion(stmt, container)):
                asserted = True
                operands = [stmt.test] if isinstance(stmt, ast.Assert) else stmt.value.args
                allowed.update(item for operand in operands for item in ast.walk(operand)
                               if _named(item, container))
        if not asserted:
            return False
        # Every reference, including nested ones, must be an admitted node.
        for item in scope_nodes:
            if _named(item, container) and item not in allowed:
                return False
            if (item is not scope and item not in allowed
                    and _binds(item, container, parents)):
                return False
        return True

    return any(references_allowlisted(container) for container in containers)
