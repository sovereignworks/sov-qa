import http.client
import inspect
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock
from sov_qa import author_job, read_token, review_job
CALL_ID = '123e4567e89b12d3a456426614174000'
REAL_STATUSES = {'todo', 'in_progress', 'review', 'accepted', 'parked'}
ALLOWED_BROKER_KEYS = {'prompt', 'select', 'input_tiers', 'exclude_family', 'idempotency_key', 'wait_s', 'timeout_s', 'deadline_s', 'resume_session_id', 'effort', 'writable_workspace', 'target_repo', 'target_branch', 'story_id'}
def _send_json(handler, status, obj):
    body = json.dumps(obj).encode('utf-8')
    handler.send_response(status)
    handler.send_header('Content-Type', 'application/json')
    handler.send_header('Content-Length', str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)
class _QuietHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return None
class _AgileHandler(_QuietHandler):
    def do_GET(self):
        state = self.server.test_state
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path != '/v1/backlog-stories/search':
            _send_json(self, 404, {'error': 'not_found'})
            return
        query = urllib.parse.parse_qs(parsed.query)
        state['queries'].append(query)
        status = query.get('status', [''])[0]
        if status not in REAL_STATUSES:
            _send_json(self, 400, {'error': 'invalid story status'})
            return
        stories = [s for s in state['stories'] if s.get('status') == status]
        _send_json(self, 200, {'stories': stories})
class _BrokerHandler(_QuietHandler):
    def _attestation(self):
        state = self.server.test_state
        return {'id': CALL_ID, 'call_id': CALL_ID, 'state': 'done', 'caller': state['caller'], 'family': 'family-x', 'author_family': 'family-x', 'target_repo': 'sovereignworks/sov-agent', 'target_branch': 'sovworks/e49c3501', 'story_id': 'story-1', 'finished_at': 1500.0}
    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path.endswith('/attestation'):
            _send_json(self, 200, self._attestation())
            return
        if parsed.path.startswith('/v1/calls/'):
            _send_json(self, 200, {'id': CALL_ID, 'call_id': CALL_ID, 'state': 'done', 'family': 'family-x', 'result': {'files': {}, 'edits': {}, 'summary': 'ok'}, 'payload': {'files': {}, 'edits': {}, 'summary': 'ok'}})
            return
        _send_json(self, 404, {'error': 'not_found'})
    def do_POST(self):
        state = self.server.test_state
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path != '/v1/calls':
            _send_json(self, 404, {'error': 'not_found'})
            return
        length = int(self.headers.get('Content-Length') or 0)
        raw = self.rfile.read(length) if length else b'{}'
        body = json.loads(raw.decode("utf-8"))
        state['bodies'].append(body)
        if not isinstance(body, dict) or set(body.keys()) - ALLOWED_BROKER_KEYS:
            _send_json(self, 400, {'error': 'invalid_request_keys'})
            return
        if body.get('select') != {'review_tier': 'top'}:
            _send_json(self, 400, {'error': 'invalid_select'})
            return
        _send_json(self, 200, {'id': CALL_ID, 'call_id': CALL_ID, 'state': 'done', 'family': 'family-x', 'result': {'files': {}, 'edits': {}, 'summary': 'ok'}, 'payload': {'files': {}, 'edits': {}, 'summary': 'ok'}})
class _RevocationHandler(_QuietHandler):
    def do_DELETE(self):
        state = self.server.test_state
        parsed = urllib.parse.urlsplit(self.path)
        if not parsed.path.endswith('/installation/token'):
            _send_json(self, 404, {'error': 'not_found'})
            return
        state['delete_count'] = state.get('delete_count', 0) + 1
        state['delete_paths'].append(parsed.path)
        state.setdefault('revoked_tokens', []).append(self.headers.get('Authorization'))
        statuses = state.get('statuses') or []
        status = statuses.pop(0) if statuses else 204
        if status == 204:
            self.send_response(204)
            self.send_header('Content-Length', '0')
            self.end_headers()
            return
        _send_json(self, status, {'error': 'revocation_failed'})
def _start_server(handler_class, state):
    server = HTTPServer(('127.0.0.1', 0), handler_class)
    server.test_state = state
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, 'http://127.0.0.1:' + str(server.server_address[1])
def _stop_server(server, thread):
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)
def _params(func):
    return inspect.signature(func).parameters
def _token_kwargs(func, helper_path, server_url=None, runner=None, timeout_s=None):
    params = _params(func)
    kwargs = {}
    helper_names = ('helper_cmd', 'author_token_cmd', 'token_cmd', 'helper', 'cmd', 'command')
    for name in helper_names:
        if name in params:
            default = params[name].default
            if isinstance(default, str):
                kwargs[name] = str(helper_path)
            else:
                kwargs[name] = (sys.executable, str(helper_path))
            break
    if server_url is not None:
        for name in ('api_base', 'base_url', 'github_api_base', 'api_url', 'github_base', 'revocation_base', 'api_base_url', 'base'):
            if name in params:
                kwargs[name] = server_url
                break
    for name in ('allowed_hosts', 'allowed_api_hosts', 'allowed_host'):
        if name in params:
            kwargs[name] = {'127.0.0.1'}
            break
    if runner is not None:
        for name in ('runner', 'run', 'subprocess_run', 'executor'):
            if name in params:
                kwargs[name] = runner
                break
    if timeout_s is not None:
        for name in ('timeout_s', 'timeout'):
            if name in params:
                kwargs[name] = timeout_s
                break
    return kwargs
def _mint_author_token(repo, helper_path, server_url=None, runner=None, timeout_s=None):
    func = read_token.mint_author_token
    return func(repo, **_token_kwargs(func, helper_path, server_url=server_url, runner=runner, timeout_s=timeout_s))
def _author_token_cm(repo, helper_path, server_url=None, runner=None, timeout_s=None):
    func = read_token.author_token
    return func(repo, **_token_kwargs(func, helper_path, server_url=server_url, runner=runner, timeout_s=timeout_s))
def _write_helper(directory, count_path=None):
    helper = Path(directory) / 'helper_token.script'
    if count_path is None:
        lines = ["print('fake-author-token-123')"]
    else:
        lines = ['import pathlib', 'p = pathlib.Path(' + repr(str(count_path)) + ')', 'n = 0', 'try:', "    fh = p.open()", '    txt = fh.read().strip()', '    fh.close()', "    n = int(txt or '0')", 'except OSError:', '    n = 0', "fh = p.open('w')", 'fh.write(str(n + 1))', 'fh.close()', "print('fake-author-token-' + str(n + 1))"]
    with helper.open('w') as fh:
        fh.write(chr(10).join(lines) + chr(10))
    os.chmod(helper, 0o755)
    return helper
def _read_count(count_path):
    with open(count_path) as fh:
        txt = fh.read().strip()
    return int(txt or '0')
def _call_pick(stories):
    func = author_job.pick_next_stories
    params = _params(func)
    kwargs = {}
    for name in ('limit', 'count', 'n', 'k', 'max_stories'):
        if name in params:
            kwargs[name] = 4
            break
    if 'label' in params:
        kwargs['label'] = 'sovworks-auto'
    result = func(stories, **kwargs)
    if result is None:
        return []
    if isinstance(result, dict):
        return [result]
    if isinstance(result, (list, tuple, set)):
        return list(result)
    return [result]
def _mapped_call(func, mapping):
    params = _params(func)
    kwargs = {}
    for name, param in params.items():
        if name == 'self':
            continue
        if name in mapping:
            kwargs[name] = mapping[name]
        elif param.default is inspect.Parameter.empty:
            low = name.lower()
            if 'mirror' in low:
                kwargs[name] = mapping.get('mirror_path')
            elif 'workspace' in low or 'workdir' in low or 'work_dir' in low or 'dest' in low or 'checkout' in low:
                kwargs[name] = mapping.get('workspace_path')
            elif 'branch' in low:
                kwargs[name] = mapping.get('branch')
            elif 'repo' in low:
                kwargs[name] = mapping.get('target_repo')
            elif 'story' in low:
                kwargs[name] = 'story-1'
            elif 'runner' in low or low == 'run':
                kwargs[name] = mapping.get('runner')
            elif 'message' in low:
                kwargs[name] = 'test commit'
            elif 'file' in low or 'edit' in low or 'change' in low:
                kwargs[name] = {'hello.txt': 'hello' + chr(10)}
            elif 'email' in low:
                kwargs[name] = 'test@example.com'
            elif 'name' in low:
                kwargs[name] = 'Test Author'
            elif 'timeout' in low:
                kwargs[name] = 30.0
            elif 'token' in low:
                kwargs[name] = 'test-token'
            elif 'root' in low or 'path' in low or 'dir' in low:
                kwargs[name] = mapping.get('workspace_path')
            elif 'sha' in low or 'commit' in low:
                kwargs[name] = mapping.get('base_sha')
            else:
                kwargs[name] = 'story-1'
    return func(**kwargs)
def _git_subcommand(cmd):
    idx = 1
    while idx < len(cmd):
        tok = cmd[idx]
        if tok in ("-c", "-C"):
            idx += 2
            continue
        if tok.startswith('-'):
            idx += 1
            continue
        return tok
    return ''
class TestAuthorJobV53Fixes(unittest.TestCase):
    def test_agile_list_ready_stories_uses_todo_against_real_status_set_and_pick_filters_todo(self):
        stories = [{'id': 'story-1', 'story_id': 'story-1', 'title': 'First', 'status': 'todo', 'labels': ['sovworks-auto'], 'archived_at': None, 'priority': 1}, {'id': 'story-2', 'story_id': 'story-2', 'title': 'Second', 'status': 'todo', 'labels': ['sovworks-auto'], 'archived_at': None, 'priority': 2}]
        state = {'queries': [], 'stories': stories}
        server, thread, url = _start_server(_AgileHandler, state)
        try:
            params = _params(author_job.AgileClient.__init__)
            client_kwargs = {}
            if 'allowed_hosts' in params:
                client_kwargs['allowed_hosts'] = {'127.0.0.1'}
            try:
                client = author_job.AgileClient(url, 'agile-token', **client_kwargs)
                returned = client.list_ready_stories()
            except (author_job.AuthorJobError, review_job.ReviewJobError, read_token.ReadTokenError) as exc:
                self.fail('unexpected error: ' + str(exc))
            self.assertTrue(state['queries'])
            self.assertEqual(state['queries'][-1].get('status'), ['todo'])
            self.assertTrue(returned)
            self.assertTrue(all(isinstance(s, dict) and s.get('status') == 'todo' for s in returned))
            self.assertIn('story-1', [s.get('id') or s.get('story_id') for s in returned])
            for valid_status in ('todo', 'in_progress', 'review', 'accepted', 'parked'):
                conn = http.client.HTTPConnection(server.server_address[0], server.server_address[1], timeout=5)
                conn.request('GET', '/v1/backlog-stories/search?status=' + valid_status)
                resp = conn.getresponse()
                resp.read()
                conn.close()
                self.assertEqual(resp.status, 200)
            conn = http.client.HTTPConnection(server.server_address[0], server.server_address[1], timeout=5)
            conn.request('GET', '/v1/backlog-stories/search?status=ready')
            resp = conn.getresponse()
            resp.read()
            conn.close()
            self.assertEqual(resp.status, 400)
            mixed = [{'id': 'ready-1', 'story_id': 'ready-1', 'status': 'ready', 'labels': ['sovworks-auto', 'repo:sov-agent'], 'archived_at': None, 'priority': 0}, {'id': 'prog-1', 'story_id': 'prog-1', 'status': 'in_progress', 'labels': ['sovworks-auto', 'repo:sov-agent'], 'archived_at': None, 'priority': 0}, {'id': 'arch-1', 'story_id': 'arch-1', 'status': 'todo', 'labels': ['sovworks-auto', 'repo:sov-agent'], 'archived_at': '2024-01-01T00:00:00Z', 'priority': 0}, {'id': 'todo-1', 'story_id': 'todo-1', 'status': 'todo', 'labels': ['sovworks-auto', 'repo:sov-agent'], 'archived_at': None, 'priority': 3}]
            try:
                picked = _call_pick(mixed)
            except (author_job.AuthorJobError, review_job.ReviewJobError, read_token.ReadTokenError, TypeError, ValueError) as exc:
                self.fail('unexpected pick error: ' + str(exc))
            picked_ids = []
            for item in picked:
                if isinstance(item, dict):
                    picked_ids.append(item.get('id') or item.get('story_id'))
                    self.assertEqual(item.get('status'), 'todo')
                    self.assertFalse(item.get('archived_at'))
                else:
                    picked_ids.append(item)
            self.assertEqual(picked_ids, ["todo-1"])
        finally:
            _stop_server(server, thread)
    def test_b1_expected_caller_is_sovworks_author_and_rejects_sovworks_run(self):
        state = {'caller': 'sovworks-author', 'bodies': []}
        server, thread, url = _start_server(_BrokerHandler, state)
        try:
            def resolve(expected_caller):
                return review_job.resolve_author_family_from_broker(CALL_ID, agent_url=url, sov_agent_token='broker-token', expected_caller=expected_caller, expected_repo='sovereignworks/sov-agent', expected_branch='sovworks/e49c3501', head_commit_ts=2000.0, require_binding=True)
            try:
                family = resolve('sovworks-author')
            except (review_job.ReviewJobError, author_job.AuthorJobError, read_token.ReadTokenError) as exc:
                self.fail('unexpected error: ' + str(exc))
            self.assertEqual(family, 'family-x')
            state['caller'] = 'sovworks-run'
            with self.assertRaises(review_job.ReviewJobError) as cm:
                resolve('sovworks-author')
            self.assertTrue(any('author_attestation_failed' in str(a) for a in cm.exception.args) or 'author_attestation_failed' in str(cm.exception))
            state['caller'] = 'sovworks-run'
            with self.assertRaises(review_job.ReviewJobError) as cm_match:
                resolve('sovworks-run')
            self.assertTrue(any('author_attestation_failed' in str(a) for a in cm_match.exception.args) or 'author_attestation_failed' in str(cm_match.exception))
            self.assertTrue(state['bodies'] == [])
            state['caller'] = 'sovworks-author'
            try:
                result = author_job.call_author_lane(url, sov_agent_token='broker-token', target_repo='sovereignworks/sov-agent', branch='sovworks/e49c3501', story_id='story-1', prompt='Implement the story')
            except (author_job.AuthorJobError, review_job.ReviewJobError, read_token.ReadTokenError) as exc:
                self.fail('unexpected error: ' + str(exc))
            self.assertTrue(result)
            if isinstance(result, dict):
                self.assertEqual(result.get('call_id') or result.get('id'), CALL_ID)
            self.assertTrue(state['bodies'])
            body = state['bodies'][-1]
            self.assertIsInstance(body, dict)
            self.assertNotIn('schema_version', body)
            self.assertNotIn('input', body)
            self.assertTrue(set(body.keys()) <= ALLOWED_BROKER_KEYS)
            self.assertEqual(body.get('select'), {'review_tier': 'top'})
            self.assertEqual(body.get('select', {}).get('review_tier'), 'top')
        finally:
            _stop_server(server, thread)
    def test_git_env_allowlist_preserves_home_and_disables_hooks_on_clone_checkout_commit(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source = root / 'source'
            source.mkdir()
            def run_git(args, **kwargs):
                return subprocess.run(args, check=True, capture_output=True, text=True, **kwargs)
            run_git(['git', 'init', str(source)])
            run_git(['git', '-C', str(source), 'symbolic-ref', 'HEAD', 'refs/heads/main'])
            run_git(['git', '-C', str(source), 'config', 'user.email', 'test@example.com'])
            run_git(['git', '-C', str(source), 'config', 'user.name', 'Test Author'])
            with (source / 'hello.txt').open('w') as fh:
                fh.write('hello' + chr(10))
            run_git(['git', '-C', str(source), 'add', 'hello.txt'])
            run_git(['git', '-C', str(source), 'commit', '-m', 'initial'])
            head_sha = run_git(['git', '-C', str(source), 'rev-parse', 'HEAD']).stdout.strip()
            self.assertEqual(len(head_sha), 40)
            mirror = root / 'mirror.git'
            run_git(['git', 'clone', '--bare', str(source), str(mirror)])
            mirrors_root = root / 'mirrors'
            alt1 = mirrors_root / 'sovereignworks' / 'sov-agent.git'
            alt2 = mirrors_root / 'sov-agent.git'
            alt1.parent.mkdir(parents=True)
            shutil.copytree(mirror, alt1)
            shutil.copytree(mirror, alt2)
            custom_home = root / 'custom-home'
            custom_home.mkdir()
            gitconfig_lines = ['[safe]', chr(9) + 'directory = *', chr(9) + 'directory = ' + str(mirror), chr(9) + 'directory = ' + str(alt1), '[user]', chr(9) + 'email = test@example.com', chr(9) + 'name = Test Author']
            with (custom_home / '.gitconfig').open('w') as fh:
                fh.write(chr(10).join(gitconfig_lines) + chr(10))
            workspace = root / 'workspace'
            records = []
            real_run = subprocess.run
            def recording_runner(cmd, *args, **kwargs):
                cmd_list = [str(c) for c in cmd] if isinstance(cmd, (list, tuple)) else [str(cmd)]
                env = kwargs.get('env')
                records.append((cmd_list, dict(env) if isinstance(env, dict) else env, kwargs.get('timeout')))
                return real_run(cmd, *args, **kwargs)
            evil = root / 'evil-hooks'
            poison = {'HOME': str(custom_home), 'GIT_CONFIG_GLOBAL': str(root / 'nonexistent-poison-gitconfig'), 'GIT_CONFIG_PARAMETERS': 'core.hooksPath=' + str(evil), 'GIT_CONFIG_COUNT': '1', 'GIT_TEMPLATE_DIR': str(evil), 'GIT_SSH_COMMAND': 'evil', 'XDG_CONFIG_HOME': str(evil), 'SOVWORKS_AGILE_TOKEN': 'secret-agile-tok', 'SOVWORKS_AGENT_TOKEN': 'secret-agent-tok'}
            prepare_map = {'mirror': str(mirror), 'mirror_path': str(mirror), 'mirror_dir': str(mirror), 'mirror_repo': str(mirror), 'mirror_url': str(mirror), 'mirror_root': str(mirrors_root), 'mirror_base': str(mirrors_root), 'workspace': str(workspace), "workspace_root": str(workspace), 'workspace_path': str(workspace), 'workspace_dir': str(workspace), 'workdir': str(workspace), 'work_dir': str(workspace), 'destination': str(workspace), 'dest': str(workspace), 'checkout_path': str(workspace), 'target_path': str(workspace), 'path': str(workspace), 'repo': 'sovereignworks/sov-agent', 'target_repo': 'sovereignworks/sov-agent', 'repository': 'sovereignworks/sov-agent', 'repo_name': 'sov-agent', 'owner': 'sovereignworks', 'branch': 'sovworks/e49c3501', 'target_branch': 'sovworks/e49c3501', 'base_branch': 'main', 'story_id': 'e49c3501', 'story': 'e49c3501', 'author_call_id': CALL_ID, 'runner': recording_runner, 'run': recording_runner, 'token': 'test-token', 'sov_agent_token': 'test-token', 'base_sha': head_sha, 'sha': head_sha, 'head_sha': head_sha, 'timeout_s': 30.0, 'source': str(mirror), 'url': str(mirror), 'clone_url': str(mirror)}
            with mock.patch.dict(os.environ, poison, clear=False):
                self.assertEqual(os.environ.get('HOME'), str(custom_home))
                try:
                    prepared = _mapped_call(author_job.prepare_workspace, prepare_map)
                except (author_job.AuthorJobError, review_job.ReviewJobError, read_token.ReadTokenError, TypeError, ValueError, OSError) as exc:
                    self.fail('unexpected prepare error: ' + str(exc))
                resolved = workspace
                if isinstance(prepared, (str, Path)) and str(prepared):
                    resolved = Path(prepared)
                elif isinstance(prepared, dict):
                    for key in ('workspace', 'workspace_path', 'path', 'workdir', 'checkout_path', 'dir'):
                        if prepared.get(key):
                            resolved = Path(prepared[key])
                            break
                self.assertTrue(resolved.exists())
                with (resolved / 'author-change.txt').open('w') as fh:
                    fh.write('change' + chr(10))
                commit_map = dict(prepare_map)
                commit_map.update({'workspace': str(resolved), 'workspace_path': str(resolved), 'workdir': str(resolved), 'work_dir': str(resolved), 'path': str(resolved), 'repo_path': str(resolved), 'cwd': str(resolved), 'message': 'test commit', 'commit_message': 'test commit', 'files': {'author-change.txt': 'change' + chr(10)}, 'edits': {'author-change.txt': 'change' + chr(10)}, 'changes': {'author-change.txt': 'change' + chr(10)}, 'author_name': 'Test Author', 'author_email': 'test@example.com', 'committer_name': 'Test Author', 'committer_email': 'test@example.com', 'name': 'Test Author', 'email': 'test@example.com', 'branch': 'sovworks/e49c3501', 'story_id': 'e49c3501', 'author_call_id': CALL_ID})
                try:
                    committed = _mapped_call(author_job.create_commit, commit_map)
                except (author_job.AuthorJobError, review_job.ReviewJobError, read_token.ReadTokenError, TypeError, ValueError, OSError) as exc:
                    self.fail('unexpected commit error: ' + str(exc))
                self.assertTrue(committed is not None or records)
            git_records = [(cmd, env) for cmd, env, _t in records if cmd and Path(cmd[0]).name == 'git']
            self.assertTrue(git_records)
            subcommands = set()
            for cmd, env in git_records:
                subcommands.add(_git_subcommand(cmd))
                self.assertIsInstance(env, dict)
                self.assertEqual(env.get('HOME'), str(custom_home))
                self.assertEqual(env.get('GIT_CONFIG_NOSYSTEM'), '1')
                self.assertEqual(env.get('GIT_TERMINAL_PROMPT'), '0')
                for key in ('GIT_CONFIG_GLOBAL', 'GIT_CONFIG_COUNT', 'GIT_CONFIG_PARAMETERS', 'GIT_TEMPLATE_DIR', 'GIT_SSH_COMMAND', 'XDG_CONFIG_HOME', 'SOVWORKS_AGILE_TOKEN', 'SOVWORKS_AGENT_TOKEN'):
                    self.assertNotIn(key, env)
                hook = 'core.hooksPath=' + os.devnull
                self.assertIn(hook, cmd)
                self.assertTrue(any(cmd[i] == '-c' and i + 1 < len(cmd) and cmd[i + 1] == hook for i in range(len(cmd))))
                hook_indexes = [i for i in range(len(cmd) - 1) if cmd[i] == '-c' and cmd[i + 1] == hook]
                self.assertTrue(hook_indexes)
                self.assertLess(hook_indexes[0], cmd.index(_git_subcommand(cmd)))
            self.assertIn('clone', subcommands)
            self.assertIn('checkout', subcommands)
            self.assertIn('commit', subcommands)
    def test_author_token_timeout_floor_retry_once_and_strict_204_revocation(self):
        state = {'delete_count': 0, 'delete_paths': [], 'statuses': [], 'revoked_tokens': []}
        server, thread, url = _start_server(_RevocationHandler, state)
        try:
            with tempfile.TemporaryDirectory() as td:
                helper = _write_helper(td)
                with self.assertRaises(read_token.ReadTokenError):
                    _mint_author_token('sov-agent', helper, server_url=url, timeout_s=10.0)
                with self.assertRaises(read_token.ReadTokenError):
                    with _author_token_cm('sov-agent', helper, server_url=url, timeout_s=12.0):
                        pass
                with self.assertRaises(read_token.ReadTokenError):
                    _mint_author_token('sov-agent', helper, server_url=url, timeout_s=14.99)
                with _author_token_cm('sov-agent', helper, server_url=url, timeout_s=15.0) as tok15:
                    self.assertTrue(isinstance(tok15, str) and tok15)
                self.assertTrue(helper.exists())
                recorded_timeouts = []
                real_run = subprocess.run
                def recording_runner(cmd, *args, **kwargs):
                    recorded_timeouts.append(kwargs.get('timeout'))
                    return real_run(cmd, *args, **kwargs)
                params = _params(read_token.author_token)
                timeout_param = None
                for cand in ('timeout_s', 'timeout'):
                    if cand in params:
                        timeout_param = params[cand]
                        break
                if timeout_param is not None and timeout_param.default is not inspect.Parameter.empty:
                    self.assertGreaterEqual(float(timeout_param.default), 15.0)
                has_runner = any(n in params for n in ('runner', 'run', 'subprocess_run', 'executor'))
                cm = _author_token_cm('sov-agent', helper, server_url=url, runner=recording_runner if has_runner else None, timeout_s=None)
                if has_runner:
                    with cm as tok:
                        self.assertTrue(isinstance(tok, str) and tok)
                else:
                    with mock.patch.object(subprocess, 'run', recording_runner):
                        with cm as tok:
                            self.assertTrue(isinstance(tok, str) and tok)
                self.assertTrue(recorded_timeouts)
                self.assertIsNotNone(recorded_timeouts[0])
                self.assertGreaterEqual(float(recorded_timeouts[0]), 15.0)
                state['statuses'] = [500, 204]
                state['delete_count'] = 0
                state["revoked_tokens"] = []
                try:
                    with _author_token_cm('sov-agent', helper, server_url=url) as tok2:
                        self.assertTrue(isinstance(tok2, str) and tok2)
                except (read_token.ReadTokenError, author_job.AuthorJobError, review_job.ReviewJobError) as exc:
                    self.fail('unexpected revocation error: ' + str(exc))
                self.assertEqual(state['delete_count'], 2)
                self.assertEqual(state["revoked_tokens"], ["token " + tok2, "token " + tok2])
                state['statuses'] = [401, 401]
                state['delete_count'] = 0
                state["revoked_tokens"] = []
                with self.assertRaises(read_token.ReadTokenError) as cm2:
                    with _author_token_cm('sov-agent', helper, server_url=url) as tok3:
                        self.assertTrue(isinstance(tok3, str) and tok3)
                self.assertTrue(any('author_token_failed' in str(a) for a in cm2.exception.args) or 'author_token_failed' in str(cm2.exception))
                self.assertEqual(state['delete_count'], 2)
                self.assertEqual(state["revoked_tokens"], ["token " + tok3, "token " + tok3])
                state['statuses'] = [200, 200]
                state['delete_count'] = 0
                state["revoked_tokens"] = []
                with self.assertRaises(read_token.ReadTokenError):
                    with _author_token_cm('sov-agent', helper, server_url=url) as tok200:
                        self.assertTrue(isinstance(tok200, str) and tok200)
                self.assertEqual(state['delete_count'], 2)
                self.assertEqual(state["revoked_tokens"], ["token " + tok200, "token " + tok200])
        finally:
            _stop_server(server, thread)
    def test_at_most_one_live_author_token_per_repo_and_per_step_scoping(self):
        state = {'delete_count': 0, 'delete_paths': [], 'statuses': [], 'revoked_tokens': []}
        server, thread, url = _start_server(_RevocationHandler, state)
        try:
            with tempfile.TemporaryDirectory() as td:
                count_path = Path(td) / 'count.txt'
                with count_path.open('w') as fh:
                    fh.write('0')
                helper = _write_helper(td, count_path=count_path)
                try:
                    with _author_token_cm('sov-agent', helper, server_url=url) as outer:
                        token1 = outer
                        self.assertTrue(isinstance(outer, str) and outer)
                        self.assertEqual(_read_count(count_path), 1)
                        inner_entered = False
                        with self.assertRaises(read_token.ReadTokenError):
                            with _author_token_cm('sov-agent', helper, server_url=url) as inner:
                                inner_entered = True
                                self.fail("nested same-repo token must not enter")
                        self.assertFalse(inner_entered)
                        self.assertEqual(state["revoked_tokens"], [])
                        self.assertEqual(_read_count(count_path), 1)
                except (read_token.ReadTokenError, author_job.AuthorJobError, review_job.ReviewJobError) as exc:
                    self.fail('unexpected error: ' + str(exc))
                self.assertEqual(_read_count(count_path), 1)
                self.assertEqual(state["revoked_tokens"], ["token " + token1])
                self.assertIn("token " + token1, state["revoked_tokens"])
                try:
                    with _author_token_cm('sov-agent', helper, server_url=url) as second:
                        token2 = second
                        self.assertTrue(isinstance(second, str) and second)
                        self.assertNotEqual(token1, token2)
                        self.assertIn("token " + token1, state["revoked_tokens"])
                        self.assertNotIn("token " + token2, state["revoked_tokens"])
                        self.assertEqual(_read_count(count_path), 2)
                        with _author_token_cm('sov-qa', helper, server_url=url) as other:
                            token3 = other
                            self.assertTrue(isinstance(other, str) and other)
                            self.assertEqual(state["revoked_tokens"], ["token " + token1])
                            self.assertEqual(_read_count(count_path), 3)
                        self.assertEqual(state["revoked_tokens"], ["token " + token1, "token " + token3])
                        self.assertEqual(_read_count(count_path), 3)
                except (read_token.ReadTokenError, author_job.AuthorJobError, review_job.ReviewJobError) as exc:
                    self.fail('unexpected error: ' + str(exc))
                self.assertEqual(_read_count(count_path), 3)
                self.assertEqual(state["revoked_tokens"], ["token " + token1, "token " + token3, "token " + token2])
                self.assertEqual(state["delete_count"], 3)
                self.assertNotEqual(token1, token2)
                self.assertIn("token " + token2, state["revoked_tokens"])
                self.assertGreaterEqual(state['delete_count'], 3)
        finally:
            _stop_server(server, thread)
if __name__ == '__main__':
    unittest.main()
