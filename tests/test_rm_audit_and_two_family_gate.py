import inspect
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.request
import zlib
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlparse
from sov_qa import author_job, auto_merge_handoff, event_queue, pr_autopilot, pr_picker, review_job, run_job, webhook_server
HEAD = '1234567890abcdef1234567890abcdef12345678'
SHA1 = '1111111111111111111111111111111111111111'
SHA2 = '2222222222222222222222222222222222222222'
REV1 = 'reviewer-call-1'
AUTHOR_CALL = 'author-call-1'
SUITE_CREATED = '2026-12-04T05:00:00Z'
REVIEW_APP_ID = 6029924
HEX_CALL = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'

def _suite_ts():
    return datetime(2026, 12, 4, 5, 0, 0, tzinfo=timezone.utc).timestamp()

def _payload_text(payload):
    if isinstance(payload, str):
        return payload
    if isinstance(payload, bytes):
        return payload.decode('utf-8', 'replace')
    if isinstance(payload, dict):
        for key in ('summary', 'text', 'body', 'content'):
            if isinstance(payload.get(key), str) and 'head_sha:' in payload[key]:
                return payload[key]
        out = payload.get('output')
        if isinstance(out, str):
            return out
        if isinstance(out, dict):
            for key in ('summary', 'text'):
                if isinstance(out.get(key), str) and 'head_sha:' in out[key]:
                    return out[key]
            parts = []
            for key in ('summary', 'text', 'title'):
                if isinstance(out.get(key), str):
                    parts.append(out[key])
            if parts:
                return '\n'.join(parts)
        for key in ('text', 'body', 'content'):
            if isinstance(payload.get(key), str):
                return payload[key]
        return json.dumps(payload)
    text = getattr(payload, 'text', None)
    if isinstance(text, str):
        return text
    return str(payload)

def _is_ok(result):
    if isinstance(result, dict):
        if 'ok' in result:
            return bool(result.get('ok'))
        if 'success' in result:
            return bool(result.get('success'))
        if result.get('status') in ('failed', 'failure', 'error'):
            return False
        if result.get('error') or result.get('code') in ('author_attestation_failed',):
            return False
        return True
    ok = getattr(result, 'ok', None)
    if ok is not None:
        return bool(ok)
    return result is not None

def _result_text(result):
    return json.dumps(result, default=str)

def _candidate_numbers(result):
    items = result
    if isinstance(result, dict):
        for key in ('candidates', 'items', 'pulls', 'prs', 'results'):
            if isinstance(result.get(key), list):
                items = result[key]
                break
        else:
            items = [result] if result else []
    nums = []
    if isinstance(items, (list, tuple, set)):
        for item in items:
            if isinstance(item, int):
                nums.append(item)
            elif isinstance(item, dict):
                for key in ('number', 'pr_number', 'pr', 'id', 'pull_number'):
                    if isinstance(item.get(key), int):
                        nums.append(item[key])
                        break
                else:
                    pr = item.get('pr')
                    if isinstance(pr, dict) and isinstance(pr.get('number'), int):
                        nums.append(pr['number'])
            else:
                for key in ('number', 'pr_number', 'pr'):
                    val = getattr(item, key, None)
                    if isinstance(val, int):
                        nums.append(val)
                        break
    return nums

def _make_check_run(family, call_id, sha):
    text = f'head_sha: {sha}\nverdict: APPROVE\nreviewer_family: {family}\nreviewer_call_id: {call_id}\nauthor_family: openai\n\nAPPROVE ok'
    cid = zlib.crc32(call_id.encode('utf-8')) % 100000 + 1
    return {'id': cid, 'name': 'review/cross-family', 'status': 'completed', 'conclusion': 'success', 'head_sha': sha, 'started_at': SUITE_CREATED, 'app': {'id': REVIEW_APP_ID}, 'output': {'title': 'review/cross-family', 'summary': text, 'text': text}}

def _author_result(files, summary='change'):
    return {'call_id': HEX_CALL, 'author_call_id': HEX_CALL, 'family': 'openai', 'author_family': 'openai', 'files': files, 'payload': {'files': files, 'summary': summary}, 'summary': summary, 'ok': True}

def _find_head_sha(obj):
    if isinstance(obj, dict):
        for key in ('head_sha', 'commit_sha', 'sha'):
            val = obj.get(key)
            if isinstance(val, str) and val:
                return val
        for key in ('head', 'pr', 'pull_request', 'result'):
            found = _find_head_sha(obj.get(key))
            if found:
                return found
        for val in obj.values():
            found = _find_head_sha(val)
            if found:
                return found
    elif isinstance(obj, (list, tuple)):
        for val in obj:
            found = _find_head_sha(val)
            if found:
                return found
    return None

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

class _LocalRewriteOpener:
    def __init__(self, local_url):
        self._local_url = local_url.rstrip('/')
    def open(self, request, data=None, timeout=30):
        if isinstance(request, str):
            url = request
            req_data = data
            headers = {}
            method = None
        else:
            url = request.full_url
            req_data = request.data if data is None else data
            headers = dict(request.header_items())
            method = request.get_method()
        if url.startswith('https://api.github.com/'):
            url = self._local_url + url[len('https://api.github.com'):]
        elif url == 'https://api.github.com':
            url = self._local_url
        rewritten = urllib.request.Request(url, data=req_data, headers=headers, method=method)
        return urllib.request.build_opener(_NoRedirect).open(rewritten, timeout=timeout)

class _State:
    def __init__(self):
        self.head_sha = HEAD
        self.head_ref = 'feature-branch'
        self.pr_number = 10
        self.pr_labels = ['sovworks-auto']
        self.pr_updated_at = '2026-12-04T05:00:00Z'
        self.check_runs = []
        self.broker_finished = 1000.0
        self.broker_caller = 'sovworks-author'
        self.suite_created_at = SUITE_CREATED
        self.forged_date = '2099-01-01T00:00:00Z'
        self.author_call_id = AUTHOR_CALL
        self.check_run_posts = []
        self.check_run_post_paths = []
        self.get_paths = []
        self.pr_posts = []
        self.label_posts = []
        self.agile_get_paths = []
        self.agile_put_paths = []
        self.detail_story = {'id': 'story-42', 'title': 'Hydrated story', 'body': 'HYDRATED_BODY_TEXT', 'acceptance_criteria': 'HYDRATED_ACCEPTANCE_TEXT'}
    def pr_dict(self, number=None):
        n = int(number) if number else self.pr_number
        return {'number': n, 'id': n, 'title': 'Test PR', 'body': 'Story\n\nSov-Author-Call-Id: ' + self.author_call_id, 'state': 'open', 'draft': False, 'merged': False, 'mergeable': True, 'head_sha': self.head_sha, 'head_ref': self.head_ref, 'head': {'sha': self.head_sha, 'ref': self.head_ref, 'label': self.head_ref}, 'base': {'ref': 'main', 'sha': SHA1}, 'labels': [{'name': x} for x in self.pr_labels], 'label_names': list(self.pr_labels), 'updated_at': self.pr_updated_at, 'created_at': SUITE_CREATED, 'user': {'login': 'sovworks-author'}, 'html_url': 'http://example.invalid/pr'}
    def broker_dict(self):
        return {'caller': self.broker_caller, 'family': 'openai', 'author_family': 'openai', 'reviewer_family': 'openai', 'call_id': self.author_call_id, 'author_call_id': self.author_call_id, 'reviewer_call_id': self.author_call_id, 'finished_at': self.broker_finished, 'created_at': self.suite_created_at, 'status': 'completed', 'state': 'done', 'target_repo': 'sovereignworks/sov-qa', 'target_branch': self.head_ref, 'ok': True}

class _Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass
    def _send(self, obj, code=200):
        body = json.dumps(obj).encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def _read_json(self):
        length = int(self.headers.get('Content-Length') or 0)
        raw = self.rfile.read(length) if length else b''
        if not raw:
            return {}
        return json.loads(raw.decode('utf-8'))
    def do_GET(self):
        state = self.server.state
        path = urlparse(self.path).path
        state.get_paths.append(path)
        if '/backlog-stories/' in path:
            state.agile_get_paths.append(path)
            self._send(state.detail_story)
            return
        if path.endswith('/backlog-stories'):
            state.agile_get_paths.append(path)
            self._send({'stories': [state.detail_story], 'items': [state.detail_story]})
            return
        if '/check-suites' in path:
            self._send({'total_count': 1, 'check_suites': [{'id': 1, 'created_at': state.suite_created_at, 'head_sha': state.head_sha, 'head_branch': state.head_ref}]})
            return
        if '/commits/' in path and '/check-runs' not in path:
            sha = path.rstrip('/').split('/')[-1]
            self._send({'sha': sha, 'commit': {'message': 'Author commit\n\nSov-Author-Call-Id: ' + state.author_call_id, 'committer': {'date': state.forged_date, 'name': 'x'}, 'author': {'date': state.forged_date, 'name': 'x'}}})
            return
        if '/check-runs' in path:
            self._send({'total_count': len(state.check_runs), 'check_runs': state.check_runs})
            return
        if '/files' in path:
            self._send([{'filename': 'src/app.py', 'status': 'modified'}])
            return
        if '/search/' in path:
            self._send({'total_count': 1, 'items': [state.pr_dict()]})
            return
        m = re.search(r'/pulls/(\d+)', path)
        if m:
            self._send(state.pr_dict(int(m.group(1))))
            return
        if '/pulls' in path:
            if 'head=' in urlparse(self.path).query:
                self._send([])
            else:
                self._send([state.pr_dict()])
            return
        if '/calls/' in path or '/call' in path or '/broker' in path or '/attest' in path:
            self._send(state.broker_dict())
            return
        merged = {}
        merged.update(state.broker_dict())
        merged.update(state.pr_dict())
        merged.update(state.detail_story)
        self._send(merged)
    def do_POST(self):
        state = self.server.state
        path = urlparse(self.path).path
        body = self._read_json()
        if '/check-runs' in path:
            state.check_run_posts.append(body)
            state.check_run_post_paths.append(path)
            self._send({'id': 123, 'name': 'review/cross-family', 'status': 'completed', 'conclusion': 'success', 'head_sha': body.get('head_sha', state.head_sha)}, code=201)
            return
        if '/pulls' in path:
            state.pr_posts.append(('POST', path, body))
            self._send({'number': 7, 'id': 7, 'html_url': 'http://example.invalid/pr/7', 'head': {'sha': state.head_sha, 'ref': state.head_ref}, 'labels': body.get('labels', []) if isinstance(body, dict) else []}, code=201)
            return
        if '/labels' in path:
            state.label_posts.append(('POST', path, body))
            labs = body.get('labels', []) if isinstance(body, dict) else body if isinstance(body, list) else []
            self._send([{'name': x} if isinstance(x, str) else x for x in labs], code=200)
            return
        if '/backlog-stories/' in path and '/status' in path:
            state.agile_put_paths.append(path)
            self._send({'ok': True}, code=200)
            return
        if '/calls' in path or '/broker' in path:
            self._send(state.broker_dict())
            return
        self._send({'ok': True, 'id': 99, 'number': 99})
    def do_PATCH(self):
        self._read_json()
        self._send({'number': 7, 'ok': True})
    def do_PUT(self):
        state = self.server.state
        path = urlparse(self.path).path
        self._read_json()
        if '/backlog-stories/' in path:
            state.agile_put_paths.append(path)
        self._send({'ok': True}, code=200)
    def do_DELETE(self):
        self.send_response(204)
        self.send_header('Content-Length', '0')
        self.end_headers()

class TestRmAuditAndTwoFamilyGate(unittest.TestCase):
    def _start(self, state):
        server = HTTPServer(('127.0.0.1', 0), _Handler)
        server.state = state
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return f'http://127.0.0.1:{server.server_address[1]}'
    def _run_review(self, url, state, review_fn, seen_path=None, repo='sov-qa', omit_require_author_binding=False):
        kwargs = dict(read_token='test-token', review_app_token='test-token', sov_agent_token='test-token', review_fn=review_fn, expected_head_sha=None, api_base='https://api.github.com', allowed_hosts={'api.github.com'}, opener=_LocalRewriteOpener(url), dry_run=False, agent_url=url, author_ledger_path=None, seen_calls_path=seen_path)
        if not omit_require_author_binding:
            kwargs['require_author_binding'] = True
        return review_job.run_review_job_for_pr('sovereignworks', repo, state.pr_number, **kwargs)
    def _make_mirror(self, root, repo='sov-qa'):
        mirror_root = root / 'mirrors'
        mirror_root.mkdir(parents=True, exist_ok=True)
        bare = mirror_root / f'{repo}.git'
        seed = root / 'seed'
        subprocess.run(['git', 'init', '-b', 'main', str(seed)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
        (seed / 'README.md').write_text('seed\n', encoding='utf-8')
        (seed / 'sov_qa').mkdir(parents=True, exist_ok=True)
        (seed / 'sov_qa' / 'pr_picker.py').write_text('# original\n', encoding='utf-8')
        subprocess.run(['git', '-C', str(seed), '-c', 'user.email=test@example.invalid', '-c', 'user.name=test', 'add', 'README.md', 'sov_qa/pr_picker.py'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
        subprocess.run(['git', '-C', str(seed), '-c', 'user.email=test@example.invalid', '-c', 'user.name=test', 'commit', '-m', 'seed'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
        subprocess.run(['git', 'init', '--bare', '-b', 'main', str(bare)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
        subprocess.run(['git', '-C', str(seed), 'push', str(bare), 'main:main'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
        workspace_root = root / 'workspaces'
        workspace_root.mkdir(parents=True, exist_ok=True)
        return mirror_root, workspace_root
    def _make_runner(self, mirror_root):
        mirror_uri = (Path(mirror_root) / 'sov-qa.git').as_uri()
        def runner(cmd, *args, **kwargs):
            if isinstance(cmd, (list, tuple)) and 'push' in cmd:
                env = dict(kwargs.get('env') or os.environ)
                env['GIT_CONFIG_COUNT'] = '1'
                env['GIT_CONFIG_KEY_0'] = f'url.{mirror_uri}.insteadOf'
                env['GIT_CONFIG_VALUE_0'] = 'https://github.com/sovereignworks/sov-qa.git'
                kwargs['env'] = env
            return subprocess.run(cmd, *args, **kwargs)
        return runner
    def _run_authoring(self, url, story, author_fn, mirror_root, workspace_root, agile_client=None, repo='sov-qa'):
        return author_job.run_story_authoring(story, owner='sovereignworks', repo=repo, agile_client=agile_client, agent_url=url, sov_agent_token='test-token', mirror_root=str(mirror_root), workspace_root=str(workspace_root), author_token_cmd=(sys.executable, '-c', "print('fake-author-token-123')"), api_base=url, allowed_hosts={'127.0.0.1'}, author_call_fn=author_fn, runner=self._make_runner(mirror_root))
    def _call_with_repo(self, fn, repo_value):
        sig = inspect.signature(fn)
        args = []
        kwargs = {}
        repo_seen = False
        for param in sig.parameters.values():
            if param.name == 'self' or param.kind in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD):
                continue
            name = param.name
            low = name.lower()
            if not repo_seen and low in ('repo', 'repository', 'target_repo', 'repo_name', 'target'):
                value = repo_value
                repo_seen = True
            elif low in ('owner', 'org', 'organization'):
                value = 'sovereignworks'
            elif 'sha' in low:
                value = HEAD
            elif 'branch' in low or 'ref' in low:
                value = 'feature-branch'
            elif low in ('prs', 'pulls', 'pull_requests', 'candidates', 'items'):
                value = []
            elif 'token' in low:
                value = 'test-token'
            elif 'label' in low:
                value = 'sovworks-auto'
            elif 'api' in low or 'base_url' in low or low.endswith('_url'):
                value = 'http://127.0.0.1:9'
            elif 'host' in low:
                value = {'127.0.0.1'}
            elif low in ('dirty', 'flag'):
                value = True
            elif 'path' in low:
                value = 'tests/test_gate.py'
            elif 'time' in low or low.endswith('_at'):
                value = 1000.0
            elif param.default is not inspect.Parameter.empty:
                continue
            else:
                value = 'test'
            if param.kind == inspect.Parameter.KEYWORD_ONLY:
                kwargs[name] = value
            else:
                args.append(value)
        if not repo_seen:
            args.insert(0, repo_value)
        return fn(*args, **kwargs)
    def test_sov_qa_allowed_across_pipeline_and_gateway_checks_still_forbidden(self):
        for mod in (run_job, auto_merge_handoff, event_queue, webhook_server):
            fn = getattr(mod, 'assert_allowed_target', None)
            self.assertIsNotNone(fn, f'{mod.__name__} missing assert_allowed_target')
            try:
                fn('sov-qa')
            except Exception as exc:
                self.fail(f'unexpected: {exc}')
            with self.assertRaises(Exception) as cm:
                fn('gateway-checks')
            self.assertEqual(str(cm.exception), 'forbidden_repo')
        store_cls = None
        for mod in (event_queue, webhook_server, run_job, auto_merge_handoff, pr_picker, review_job, author_job):
            store_cls = getattr(mod, 'SqliteTestDirtyFlagStore', None)
            if store_cls is not None:
                break
        self.assertIsNotNone(store_cls, 'SqliteTestDirtyFlagStore missing')
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / 'dirty.sqlite3'
            store = store_cls(db_path)
            self.assertIsNotNone(store)
            try:
                self._call_with_repo(store.mark_repo_dirty, 'sov-qa')
            except Exception as exc:
                self.fail(f'SqliteTestDirtyFlagStore.mark_repo_dirty sov-qa unexpected: {exc}')
            with self.assertRaises(Exception) as cm:
                self._call_with_repo(store.mark_repo_dirty, 'gateway-checks')
            self.assertEqual(str(cm.exception), 'forbidden_repo')
            with self.assertRaises(Exception) as cm:
                event_queue.SqliteTestDirtyFlagStore(db_path).mark_repo_dirty('gateway-checks', 'd1')
            self.assertEqual(str(cm.exception), 'forbidden_repo')
        with self.assertRaises(Exception) as cm:
            run_job.run_merge_handoff_for_pr('sovereignworks', 'gateway-checks', 1, github_token='tok')
        self.assertEqual(str(cm.exception), 'forbidden_repo')
        with self.assertRaises(Exception) as cm:
            auto_merge_handoff.verify_review_check_passed('sovereignworks', 'gateway-checks', HEAD, github_token='tok')
        self.assertEqual(str(cm.exception), 'forbidden_repo')
        with self.assertRaises(Exception) as cm:
            review_job.run_review_job_for_pr('sovereignworks', 'gateway-checks', 1, read_token='tok', review_app_token='tok', sov_agent_token='tok')
        self.assertEqual(str(cm.exception), 'forbidden_repo')
        pick_review = getattr(pr_picker, 'pick_review_candidates', None)
        self.assertIsNotNone(pick_review, 'pr_picker.pick_review_candidates missing')
        with self.assertRaises(Exception) as cm:
            self._call_with_repo(pick_review, 'gateway-checks')
        self.assertEqual(str(cm.exception), 'forbidden_repo')
        with self.assertRaises(Exception) as cm:
            pr_picker.pick_review_candidates('sovereignworks', 'gateway-checks', [], github_token='tok')
        self.assertEqual(str(cm.exception), 'forbidden_repo')
        state = _State()
        url = self._start(state)
        def dummy_review(snapshot):
            return {'verdict': 'APPROVE', 'summary': 'ok', 'reviewer_family': 'meta', 'family': 'meta', 'reviewer_call_id': REV1, 'call_id': REV1}
        with self.assertRaises(Exception) as cm:
            self._run_review(url, state, dummy_review, repo='gateway-checks')
        self.assertEqual(str(cm.exception), 'forbidden_repo')
    def test_author_family_header_and_two_family_second_review_on_sov_qa_and_protected_paths(self):
        try:
            payload = review_job.build_review_check_payload(HEAD, verdict='APPROVE', summary='ok', reviewer_family='meta', reviewer_call_id=REV1, author_family='openai')
        except Exception as exc:
            self.fail(f'unexpected: {exc}')
        self.assertTrue(payload['output']['summary'].startswith(f'head_sha: {HEAD}\nverdict: APPROVE\nreviewer_family: meta\nreviewer_call_id: {REV1}\nauthor_family: openai\n\n'))
        for field in ('author_family', 'reviewer_family', 'reviewer_call_id'):
            for bad_sep in ('\n', '\r', '\r\n'):
                base_kwargs = dict(verdict='APPROVE', summary='ok', reviewer_family='meta', reviewer_call_id=REV1, author_family='openai')
                base_kwargs[field] = base_kwargs[field] + bad_sep + 'injected: x'
                with self.assertRaises(ValueError, msg=f'{field} injection {bad_sep!r} must raise ValueError'):
                    review_job.build_review_check_payload(HEAD, **base_kwargs)
        state = _State()
        url = self._start(state)
        calls = {'n': 0}
        def review_fn(snapshot):
            calls['n'] += 1
            fam = 'meta' if calls['n'] % 2 == 1 else 'google'
            return {'verdict': 'APPROVE', 'decision': 'APPROVE', 'summary': 'ok', 'reviewer_family': fam, 'family': fam, 'model_family': fam, 'reviewer_call_id': f'reviewer-call-{calls["n"]}', 'call_id': f'reviewer-call-{calls["n"]}'}
        try:
            result = self._run_review(url, state, review_fn)
        except Exception as exc:
            self.fail(f'unexpected: {exc}')
        self.assertTrue(_is_ok(result), f'review should succeed: {_result_text(result)}')
        self.assertEqual(len(state.check_run_posts), 2, f'expected 2 check runs, got {state.check_run_posts}')
        self.assertEqual(state.check_run_post_paths, ['/repos/sovereignworks/sov-qa/check-runs', '/repos/sovereignworks/sov-qa/check-runs'])
        families = []
        for body in state.check_run_posts:
            self.assertEqual(body.get('head_sha'), HEAD)
            self.assertEqual(body.get('status'), 'completed')
            self.assertEqual(body.get('conclusion'), 'success')
            btext = _payload_text(body)
            blines = btext.splitlines()
            self.assertIn('verdict: APPROVE', blines)
            header = []
            for line in blines:
                if line == '':
                    break
                header.append(line)
            self.assertIn('author_family: openai', header)
            fam = None
            for line in blines:
                if line.startswith('reviewer_family:'):
                    fam = line.split(':', 1)[1].strip()
            self.assertIsNotNone(fam)
            families.append(fam)
        self.assertEqual(set(families), {'meta', 'google'})
        self.assertNotIn('openai', families)
        posted_runs = []
        for i, body in enumerate(state.check_run_posts):
            run = dict(body)
            run['id'] = 100 + i
            run['app'] = {'id': 6029924}
            run['started_at'] = '2026-12-04T05:01:0' + str(i) + 'Z'
            posted_runs.append(run)
        state.check_runs = [dict(posted_runs[0])]
        try:
            rejected = pr_picker.pick_merge_candidates('sovereignworks', 'sov-qa', [state.pr_dict()], github_token='test-token', required_label='sovworks-auto', api_base=url, allowed_hosts={'127.0.0.1'})
        except Exception as exc:
            self.fail(f'unexpected: {exc}')
        self.assertNotIn(10, _candidate_numbers(rejected))
        state.check_runs = [dict(r) for r in posted_runs]
        try:
            accepted = pr_picker.pick_merge_candidates('sovereignworks', 'sov-qa', [state.pr_dict()], github_token='test-token', required_label='sovworks-auto', api_base=url, allowed_hosts={'127.0.0.1'})
        except Exception as exc:
            self.fail(f'unexpected: {exc}')
        self.assertIn(10, _candidate_numbers(accepted))
    def test_b1_strict_by_default_snapshot_head_ref_and_no_prod_disable(self):
        state = _State()
        state.pr_updated_at = '2026-12-04T05:12:34Z'
        url = self._start(state)
        try:
            snap = pr_autopilot.fetch_pr_snapshot('sovereignworks', 'sov-qa', 10, github_token='test-token', api_base='https://api.github.com', allowed_hosts={'api.github.com'}, opener=_LocalRewriteOpener(url))
        except Exception as exc:
            self.fail(f'unexpected: {exc}')
        self.assertIn('head_ref', snap)
        self.assertEqual(snap['head_ref'], state.head_ref)
        self.assertEqual(snap['updated_at'], '2026-12-04T05:12:34Z')
        params = inspect.signature(review_job.run_review_job_for_pr).parameters
        self.assertIn('require_author_binding', params)
        self.assertIs(params['require_author_binding'].default, True)
        try:
            review_job.run_review_job_for_pr('sovereignworks', 'sov-qa', 10, read_token='test-token', review_app_token='test-token', sov_agent_token='test-token', review_fn=None, expected_head_sha=None, api_base='https://api.github.com', allowed_hosts={'api.github.com'}, opener=_LocalRewriteOpener(url), dry_run=False, agent_url=url, require_author_binding=False, author_ledger_path=None, seen_calls_path=None)
        except Exception as exc:
            self.assertIn('invalid_arguments', str(exc))
        else:
            self.fail('prod path cannot turn off B1: expected invalid_arguments')
        state.broker_caller = 'sovworks-run'
        def review_fn(snapshot):
            return {'verdict': 'APPROVE', 'summary': 'ok', 'reviewer_family': 'meta', 'family': 'meta', 'reviewer_call_id': REV1, 'call_id': REV1}
        try:
            default_result = self._run_review(url, state, review_fn, omit_require_author_binding=True)
        except Exception as exc:
            self.assertIn('author_attestation_failed', str(exc))
        else:
            self.assertFalse(_is_ok(default_result), f'default B1 must fail with sovworks-run: {_result_text(default_result)}')
            self.assertIn('author_attestation_failed', _result_text(default_result))
    def test_b1_github_server_timestamp_strict_lt_and_replay_protection(self):
        state = _State()
        state.pr_updated_at = '2026-12-04T06:00:00Z'
        state.suite_created_at = SUITE_CREATED
        url = self._start(state)
        counter = {'n': 0}
        def review_fn(snapshot):
            counter['n'] += 1
            fam = 'meta' if counter['n'] % 2 == 1 else 'google'
            return {'verdict': 'APPROVE', 'summary': 'ok', 'reviewer_family': fam, 'family': fam, 'reviewer_call_id': f'r-{counter["n"]}', 'call_id': f'r-{counter["n"]}'}
        def expect_attestation_failure(seen_path=None):
            try:
                result = self._run_review(url, state, review_fn, seen_path=seen_path)
            except Exception as exc:
                self.assertIn('author_attestation_failed', str(exc))
            else:
                self.assertFalse(_is_ok(result), f'B1 must fail: {_result_text(result)}')
                self.assertIn('author_attestation_failed', _result_text(result))
        state.broker_finished = _suite_ts()
        expect_attestation_failure()
        state.broker_finished = _suite_ts() + 60.0
        state.forged_date = '2099-01-01T00:00:00Z'
        state.suite_created_at = SUITE_CREATED
        state.get_paths.clear()
        expect_attestation_failure()
        self.assertIn(f'/repos/sovereignworks/sov-qa/commits/{HEAD}/check-suites', state.get_paths)
        with tempfile.TemporaryDirectory() as td:
            seen_path = str(Path(td) / 'seen.json')
            state.broker_finished = 1000.0
            state.head_sha = SHA1
            state.pr_number = 10
            try:
                first = self._run_review(url, state, review_fn, seen_path=seen_path)
            except Exception as exc:
                self.fail(f'unexpected: {exc}')
            self.assertTrue(_is_ok(first), f'first review should succeed: {_result_text(first)}')
            try:
                again = self._run_review(url, state, review_fn, seen_path=seen_path)
            except Exception as exc:
                self.fail(f'unexpected: {exc}')
            self.assertTrue(_is_ok(again), f're-review same pr/head should succeed: {_result_text(again)}')
            state.pr_number = 11
            state.head_sha = SHA1
            expect_attestation_failure(seen_path=seen_path)
            state.pr_number = 10
            state.head_sha = SHA2
            expect_attestation_failure(seen_path=seen_path)
    def test_pre_write_protected_path_check_gitattributes_blocked_and_rules_protected(self):
        state = _State()
        url = self._start(state)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mirror_root, workspace_root = self._make_mirror(root)
            story = {'id': 'story-1', 'title': 'Protected story', 'repo': 'sov-qa', 'body': 'do work', 'acceptance_criteria': 'works', 'labels': ['sovworks-auto']}
            def author_fn(*args, **kwargs):
                return _author_result({'src/ok.py': 'x=1\n', 'rules/policy.yml': 'policy: 1\n'})
            try:
                self._run_authoring(url, story, author_fn, mirror_root, workspace_root)
            except Exception as exc:
                self.assertIn('protected_path_requires_mark_merge', str(exc))
            else:
                self.fail('expected protected_path_requires_mark_merge')
            self.assertEqual(list(workspace_root.rglob('ok.py')), [], 'src/ok.py must never be written on rejected payload')
            self.assertEqual(list(workspace_root.rglob('policy.yml')), [], 'rules/policy.yml must never be written on rejected payload')
            workspace2 = root / 'apply_ws'
            workspace2.mkdir(parents=True, exist_ok=True)
            try:
                author_job.apply_author_changes(str(workspace2), {'files': {'ok.py': 'x=1\n', 'sub/.gitattributes': '* filter=evil\n'}})
            except Exception as exc:
                self.assertIn('invalid_author_path', str(exc))
            else:
                self.fail('expected invalid_author_path for .gitattributes')
            self.assertFalse((workspace2 / 'ok.py').exists(), 'ok.py must never be written when .gitattributes blocked')
            self.assertFalse((workspace2 / 'sub' / '.gitattributes').exists(), 'sub/.gitattributes must never be written')
            workspace3 = root / 'apply_ws_gitmodules'
            workspace3.mkdir(parents=True, exist_ok=True)
            try:
                author_job.apply_author_changes(str(workspace3), {'files': {'ok_mod.py': 'x=1\n', 'sub/.gitmodules': '[submodule]\n'}})
            except Exception as exc:
                self.assertIn('invalid_author_path', str(exc))
            else:
                self.fail('expected invalid_author_path for .gitmodules')
            self.assertFalse((workspace3 / 'ok_mod.py').exists(), 'ok_mod.py must never be written when .gitmodules blocked')
            self.assertFalse((workspace3 / 'sub' / '.gitmodules').exists(), 'sub/.gitmodules must never be written')
            workspace4 = root / 'apply_ws_gitmodules_root'
            workspace4.mkdir(parents=True, exist_ok=True)
            try:
                author_job.apply_author_changes(str(workspace4), {'files': {'ok_mod.py': 'x=1\n', '.gitmodules': '[submodule]\n'}})
            except Exception as exc:
                self.assertIn('invalid_author_path', str(exc))
            else:
                self.fail('expected invalid_author_path for .gitmodules')
            self.assertFalse((workspace4 / 'ok_mod.py').exists(), 'ok_mod.py must never be written when .gitmodules blocked')
            self.assertFalse((workspace4 / '.gitmodules').exists(), '.gitmodules must never be written')
    def test_needs_mark_merge_strips_sovworks_auto_picker_blocks_it_and_agile_hydration(self):
        state = _State()
        url = self._start(state)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mirror_root, workspace_root = self._make_mirror(root)
            story = {'id': 'story-9', 'title': 'CODEOWNERS change', 'repo': 'sov-qa', 'body': 'update owners', 'acceptance_criteria': 'done', 'labels': ['needs-mark-merge', 'sovworks-auto']}
            def author_fn(*args, **kwargs):
                return _author_result({'.github/CODEOWNERS': '* @team\n'}, summary='owners')
            try:
                result = self._run_authoring(url, story, author_fn, mirror_root, workspace_root)
            except Exception as exc:
                self.fail(f'unexpected: {exc}')
            self.assertEqual(state.pr_posts, [('POST', '/repos/sovereignworks/sov-qa/pulls', {'title': 'CODEOWNERS change', 'head': 'sovworks/story-9', 'base': 'main', 'body': 'CODEOWNERS change\n\nStory-Id: story-9\nSov-Author-Call-Id: ' + 'a' * 32 + '\nSov-Story-Id: story-9\n'})])
            self.assertEqual(state.label_posts, [('POST', '/repos/sovereignworks/sov-qa/issues/7/labels', {'labels': ['needs-mark-merge']})])
            state.pr_labels = ['sovworks-auto', 'needs-mark-merge']
            state.check_runs = [_make_check_run('meta', 'reviewer-call-1', HEAD), _make_check_run('google', 'reviewer-call-2', HEAD)]
            try:
                picked = pr_picker.pick_merge_candidates('sovereignworks', 'sov-qa', [state.pr_dict()], github_token='test-token', required_label='sovworks-auto', api_base=url, allowed_hosts={'127.0.0.1'})
            except Exception as exc:
                self.fail(f'unexpected: {exc}')
            self.assertNotIn(10, _candidate_numbers(picked))
            state.pr_labels = ['sovworks-auto', 'needs-mark']
            try:
                picked2 = pr_picker.pick_merge_candidates('sovereignworks', 'sov-qa', [state.pr_dict()], github_token='test-token', required_label='sovworks-auto', api_base=url, allowed_hosts={'127.0.0.1'})
            except Exception as exc:
                self.fail(f'unexpected: {exc}')
            self.assertNotIn(10, _candidate_numbers(picked2))
            state.pr_posts.clear()
            state.label_posts.clear()
            state.agile_get_paths.clear()
            state.agile_put_paths.clear()
            workspace_root2 = root / 'workspaces2'
            workspace_root2.mkdir(parents=True, exist_ok=True)
            summary_story = {'id': 'story-42', 'title': 'Gate code change', 'labels': ['repo:sov-qa', 'gate-code', 'sovworks-auto']}
            captured = {'prompt': ''}
            def author_fn2(ctx):
                captured['prompt'] = ctx['prompt']
                return _author_result({'sov_qa/pr_picker.py': 'x=1\n'}, summary='gate')
            agile_client = author_job.AgileClient(url, 'test-token', allowed_hosts={'127.0.0.1'})
            try:
                result2 = self._run_authoring(url, summary_story, author_fn2, mirror_root, workspace_root2, agile_client=agile_client, repo=None)
            except Exception as exc:
                self.fail(f'unexpected: {exc}')
            captured_prompt = captured['prompt']
            self.assertIn('HYDRATED_BODY_TEXT', captured_prompt)
            self.assertIn('HYDRATED_ACCEPTANCE_TEXT', captured_prompt)
            self.assertIn('/v1/backlog-stories/story-42', state.agile_get_paths)
            self.assertIn('/v1/backlog-stories/story-42/status', state.agile_put_paths)
            self.assertEqual(state.pr_posts, [('POST', '/repos/sovereignworks/sov-qa/pulls', {'title': 'Gate code change', 'head': 'sovworks/story-42', 'base': 'main', 'body': 'Gate code change\n\nStory-Id: story-42\nSov-Author-Call-Id: ' + 'a' * 32 + '\nSov-Story-Id: story-42\n'})])
            self.assertEqual(state.label_posts, [('POST', '/repos/sovereignworks/sov-qa/issues/7/labels', {'labels': ['sovworks-auto']})])
            self.assertTrue(_is_ok(result2), f'gate-code authoring should succeed: {_result_text(result2)}')
            head_sha = _find_head_sha(result2)
            mirror = mirror_root / 'sov-qa.git'
            if not head_sha:
                refs = subprocess.run(['git', '--git-dir', str(mirror), 'for-each-ref', '--format=%(refname) %(objectname)', 'refs/heads'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                self.assertEqual(refs.returncode, 0, refs.stderr)
                for line in refs.stdout.splitlines():
                    refname, _, sha = line.partition(' ')
                    if sha and not refname.endswith('/main'):
                        head_sha = sha.strip()
                        break
            self.assertTrue(head_sha, f'no head_sha in result: {_result_text(result2)}')
            shown = subprocess.run(['git', '--git-dir', str(mirror), 'show', f'{head_sha}:sov_qa/pr_picker.py'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.assertEqual(shown.returncode, 0, shown.stderr)
            self.assertEqual(shown.stdout, 'x=1\n')

if __name__ == '__main__':
    unittest.main()
