import base64
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import traceback
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import sov_qa.author_job as author_job
from sov_qa import read_token, review_job

author = author_job


STORY = 'a4b0a1e4'
REPO = 'sov-qa'
OWNER = 'sovereignworks'
BRANCH = 'sovworks/' + STORY
CALL = 'a' * 32
SHA = 'b' * 40
TOKEN = 'author-fixture-secret-0123456789'
AGENT = 'agent-fixture-secret-0123456789'
AGILE = 'agile-fixture-secret-0123456789'
HOSTS = {'127.0.0.1'}
FAMILY = 'meta'
PR = '/repos/sovereignworks/sov-qa/pulls'
LABELS = '/repos/sovereignworks/sov-qa/issues/7/labels'
BACKLOG = '/v1/backlog-stories/'
LEDGER_KEYS = set('timestamp action story_id repo branch pr head_sha author_call_id author_family rework_round review_check_id verdict merge_sha deploy_report_id error_code ok'.split())


def story(repo=REPO, **overrides):
    return dict({'id': STORY, 'target_repo': repo, 'status': 'todo',
                 'labels': ['sovworks-auto'], 'title': 'Author test'}, **overrides)


class Handler(BaseHTTPRequestHandler):
    def dispatch(self):
        size = int(self.headers.get('Content-Length', '0'))
        payload = json.loads(self.rfile.read(size)) if size else None
        url = urlsplit(self.path)
        self.server.requests.append((self.command, url.path, payload, dict(self.headers), url.query))
        try:
            status, response = self.server.route(self.command, url.path, payload)
        except Exception as exc:
            self.server.errors.append(repr(exc))
            raise
        data = b'' if response is None else json.dumps(response).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_DELETE = do_PATCH = do_PUT = dispatch

    def log_message(self, *args):
        pass


class ContractCase(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.installations = []
        self.server = HTTPServer(('127.0.0.1', 0), Handler)
        self.addCleanup(self.server.server_close)
        self.server.requests = []
        self.server.errors = []
        self.server.route = self.route
        worker = threading.Thread(target=self.server.serve_forever,
                                  kwargs={'poll_interval': 0.01})
        worker.start()
        self.addCleanup(worker.join)
        self.addCleanup(self.server.shutdown)
        self.addCleanup(self.assertEqual, self.server.errors, [])
        self.url = 'http://127.0.0.1:' + str(self.server.server_port)
        self.agile = author.AgileClient(self.url, AGILE, allowed_hosts=HOSTS)
        self.attestation = {'id': CALL, 'state': 'done', 'family': FAMILY,
                            'caller': 'sovworks-author', 'target_repo': OWNER + '/' + REPO,
                            'target_branch': BRANCH, 'story_id': STORY, 'finished_at': 100}
        self.known_call_ids = {CALL}
        self.family_by_call = {}
        self.files = {'result.txt': 'initial\n'}
        self.calls = []
        self.pr = None
        self.labels = set()
        self.ready = [story()]
        self.revocation_status = 204
        self.helper_log = self.root / 'mints'
        self.helper = (sys.executable, '-c',
                       'import sys; from pathlib import Path; '
                       'p = Path(sys.argv[1]); '
                       'p.write_text((p.read_text() if p.exists() else "") + sys.argv[2] + "\\n"); '
                       'print(' + repr(TOKEN) + ')', str(self.helper_log))

    def route(self, method, path, payload):
        if (method, path) == ('DELETE', '/installation/token'):
            return self.revocation_status, None
        if (method, path) == ('GET', BACKLOG + 'search'):
            return 200, {'stories': self.ready}
        if (method, path) == ('GET', BACKLOG + STORY):
            return 200, story()
        if (method, path) in {('PUT', BACKLOG + STORY + '/status'),
                              ('POST', BACKLOG + STORY + '/delivery')}:
            return 204, None
        if (method, path) == ('POST', '/v1/calls'):
            self.calls.append(payload)
            cid = format(len(self.calls), '032x')
            self.known_call_ids.add(cid)
            return 201, {'id': cid, 'state': 'done', 'result': {'files': self.files}}
        if method == 'GET' and path.startswith('/v1/calls/') and path.endswith('/attestation'):
            cid = path.split('/')[3]
            if cid not in self.known_call_ids:
                return 404, {}
            attestation = dict(self.attestation, id=cid)
            if cid in self.family_by_call:
                attestation['family'] = self.family_by_call[cid]
            return 200, attestation
        if method == 'GET' and path.endswith('/pulls'):
            return 200, [self.pr] if path == PR and self.pr else []
        if (method, path) == ('POST', PR):
            self.pr = dict(payload, number=7)
            return 201, self.pr
        if (method, path) == ('PATCH', PR + '/7'):
            self.pr.update(payload)
            return 200, self.pr
        if (method, path) == ('POST', LABELS):
            self.labels.update(payload['labels'])
            return 200, sorted(self.labels)
        if (method, path) == ('DELETE', LABELS + '/sovworks-auto'):
            self.labels.remove('sovworks-auto')
            return 204, None
        self.server.errors.append('Unexpected request ' + method + ' ' + path)
        return 404, {}

    def requests(self, method, path):
        return [r for r in self.server.requests if r[:2] == (method, path)]

    def assert_revocations(self, count):
        calls = self.requests('DELETE', '/installation/token')
        self.assertEqual(len(calls), count)
        self.assertEqual([r[3]['Authorization'] for r in calls], ['token ' + TOKEN] * count)

    def test_b1_bound_and_fail_closed(self):
        baseline = dict(self.attestation)
        binding = dict(agent_url=self.url, sov_agent_token=AGENT,
                       expected_caller='sovworks-author', expected_repo=OWNER + '/' + REPO,
                       expected_branch=BRANCH, head_commit_ts=100, require_binding=True)
        for repo, finished in ((OWNER + '/' + REPO, 99), (REPO, 99.5)):
            with self.subTest(repo=repo, finished=finished):
                self.attestation = dict(baseline, target_repo=repo, finished_at=finished)
                self.assertEqual(review_job.resolve_author_family_from_broker(CALL, **binding), FAMILY)
        bad = [('caller', 'human'), ('caller', 'sovworks-review'),
               ('target_repo', 'other/' + REPO), ('target_repo', 'sov-agent'),
               ('target_branch', 'sovworks/wrong'), ('finished_at', 100.001),
               ('finished_at', True)]
        for field, value in bad:
            with self.subTest(field=field, value=value):
                self.attestation = dict(baseline, **{field: value})
                with self.assertRaisesRegex(review_job.ReviewJobError, '^author_attestation_failed$'):
                    review_job.resolve_author_family_from_broker(CALL, **binding)
        for field in ('caller', 'target_repo', 'target_branch', 'finished_at'):
            with self.subTest(missing=field):
                self.attestation = dict(baseline)
                del self.attestation[field]
                with self.assertRaisesRegex(review_job.ReviewJobError, '^author_attestation_failed$'):
                    review_job.resolve_author_family_from_broker(CALL, **binding)
        self.attestation = baseline
        del binding['head_commit_ts']
        with self.assertRaisesRegex(review_job.ReviewJobError, '^author_attestation_failed$'):
            review_job.resolve_author_family_from_broker(CALL, **binding)
        attestation_requests = [r for r in self.server.requests
                                if r[0] == 'GET' and r[1].startswith('/v1/calls/')
                                and r[1].endswith('/attestation')]
        self.assertTrue(attestation_requests)
        self.assertEqual([r[1] for r in attestation_requests],
                         ['/v1/calls/' + CALL + '/attestation'] * len(attestation_requests))

    def test_author_token_mints_revokes_and_hides_helper_failure(self):
        options = dict(helper_cmd=self.helper, api_base=self.url, allowed_hosts=HOSTS)
        with read_token.author_token(REPO, **options) as token:
            self.assertEqual(token, TOKEN)
            self.assert_revocations(0)
        with self.assertRaisesRegex(RuntimeError, '^body error$'):
            with read_token.author_token(REPO, **options):
                raise RuntimeError('body error')
        self.assert_revocations(2)
        self.assertEqual(self.helper_log.read_text().splitlines(), [REPO, REPO])
        failing = (sys.executable, '-c', 'import sys; print(sys.argv[1]); '
                   'print(sys.argv[1], file=sys.stderr); sys.exit(2)', TOKEN)
        with self.assertRaisesRegex(read_token.ReadTokenError, '^author_token_failed$') as caught:
            read_token.mint_author_token(REPO, helper_cmd=failing)
        self.assertNotIn(TOKEN, ''.join(traceback.format_exception(caught.exception)))
        self.revocation_status = 500
        with self.assertRaisesRegex(read_token.ReadTokenError, '^author_token_failed$') as caught:
            with read_token.author_token(REPO, **options) as token:
                self.assertEqual(token, TOKEN)
        self.assertNotIn(TOKEN, ''.join(traceback.format_exception(caught.exception)))
        self.assert_revocations(4)

    def test_agile_intake_caps_and_merged_delivery(self):
        self.ready = [story('outside'), story('other/sov-agent'), story('sov-agent', status='accepted'),
                      story(), story('sov-agent'), story('sov-agent', id='00000002'),
                      story('sov-agile'), story('sov-console')]
        ready = self.agile.list_ready_stories()
        query = self.requests('GET', BACKLOG + 'search')[0][4]
        self.assertEqual(parse_qs(query), {'label': ['sovworks-auto'], 'status': ['todo'], 'archived': ['false']})
        self.assertEqual(author.pick_next_stories(ready), [self.ready[3], self.ready[4]])
        active = {'repo': REPO, 'head': {'ref': BRANCH}, 'labels': ['sovworks-auto']}
        self.assertEqual(author.pick_next_stories(ready, [active]), [self.ready[4]])
        second = dict(active, repo='sov-agent')
        self.assertEqual(author.pick_next_stories(ready, [active, second]), [])
        result = author.run_author_job(agile_client=self.agile, dry_run=True,
                                       open_prs_by_repo={REPO: [active]})
        self.assertEqual([item['repo'] for item in result['results']], ['sov-agent'])
        before = len(self.server.requests)
        with self.assertRaisesRegex(author.AuthorJobError, '^invalid_story_status$'):
            self.agile.set_story_status(STORY, 'accepted')
        self.assertEqual(len(self.server.requests), before)
        result = author.sync_merged_story(STORY, SHA, agile_client=self.agile, deploy_report_id='deploy-7')
        self.assertEqual(result['merge_sha'], SHA)
        self.assertEqual(self.requests('PUT', BACKLOG + STORY + '/status')[0][2],
                         {'status': 'review', 'by': 'sovworks-author', 'reason': 'merged'})
        delivery = self.requests('POST', BACKLOG + STORY + '/delivery')[0]
        self.assertEqual(delivery[2], {'sha': SHA, 'deploy_report_id': 'deploy-7'})
        self.assertRegex(delivery[3]['Idempotency-Key'], '^[a-f0-9]{64}$')
        self.assertFalse(any(r[1].endswith('/acceptance') for r in self.server.requests))

    def init_git(self):
        self.git_env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
        self.git_env.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull,
                            EMAIL='', GIT_TERMINAL_PROMPT='0')
        self.mirror = self.root / (REPO + '.git')
        seed = self.root / 'seed'
        self.git('init', '--bare', '--initial-branch=main', str(self.mirror))
        self.git('init', '--initial-branch=main', str(seed))
        (seed / 'README').write_text('base\n', encoding='utf-8')
        self.git('-C', str(seed), 'add', 'README')
        self.git('-C', str(seed), '-c', 'user.name=Fixture', '-c', 'user.email=fixture@localhost',
                 'commit', '-m', 'Seed')
        self.git('-C', str(seed), 'push', str(self.mirror), 'main')
        self.pushes = []
        self.ledger = self.root / 'ledger.jsonl'

    def git(self, *args):
        return subprocess.run(['git', *args], check=True, capture_output=True, text=True,
                              timeout=10, env=self.git_env).stdout.strip()

    def run_git(self, cmd, **kwargs):
        env = dict(self.git_env)
        if 'push' in cmd:
            url = 'https://github.com/' + OWNER + '/' + REPO + '.git'
            self.assertEqual(cmd[-2:], [url, 'HEAD:refs/heads/' + BRANCH])
            self.assertNotIn(TOKEN, ' '.join(cmd))
            passed = kwargs['env']
            header = next(v for k, v in passed.items() if k.startswith('GIT_CONFIG_VALUE_')
                          and v.startswith('Authorization: Basic '))
            self.assertEqual(base64.b64decode(header.split()[-1]).decode(), 'x-access-token:' + TOKEN)
            # Rewrite only the GitHub URL to the local bare remote in the child process.
            env.update({k: v for k, v in passed.items() if k.startswith('GIT_CONFIG_')})
            index = int(env['GIT_CONFIG_COUNT'])
            env['GIT_CONFIG_COUNT'] = str(index + 1)
            env['GIT_CONFIG_KEY_' + str(index)] = 'url.' + self.mirror.as_uri() + '.insteadOf'
            env['GIT_CONFIG_VALUE_' + str(index)] = url
            self.pushes.append(tuple(cmd))
        kwargs['env'] = env
        return subprocess.run(cmd, **kwargs)

    def options(self, workspace):
        return dict(agile_client=self.agile, agent_url=self.url, sov_agent_token=AGENT,
                    mirror_root=self.root, workspace_root=self.root / workspace,
                    author_token_cmd=self.helper, api_base=self.url, allowed_hosts=HOSTS,
                    ledger_path=self.ledger, runner=self.run_git)

    def rows(self):
        text = self.ledger.read_text(encoding='utf-8')
        for secret in (TOKEN, AGENT, AGILE):
            self.assertNotIn(secret, text)
        rows = [json.loads(line) for line in text.splitlines()]
        for row in rows:
            self.assertEqual(set(row), LEDGER_KEYS)
            self.assertRegex(row['timestamp'], '^\\d{4}-\\d{2}-\\d{2}T.*Z$')
        return rows

    def assert_head(self, result, parent=None):
        head = self.git('--git-dir', str(self.mirror), 'rev-parse', BRANCH)
        self.assertEqual(head, result['head_sha'])
        self.assertRegex(result['author_call_id'], '^[a-f0-9]{32}$')
        message = self.git('--git-dir', str(self.mirror), 'show', '-s', '--format=%B', head)
        self.assertEqual(message.splitlines()[-2:], ['Sov-Author-Call-Id: ' + result['author_call_id'],
                                                    'Sov-Story-Id: ' + STORY])
        if parent:
            self.assertEqual(self.git('--git-dir', str(self.mirror), 'rev-parse', head + '^'), parent)
        return head

    def test_full_authoring_pipeline(self):
        self.init_git()
        result = author.run_story_authoring(story(), **self.options('author'))
        self.assertEqual((result['action'], result['branch'], result['pr']), ('authored', BRANCH, 7))
        head = self.assert_head(result)
        self.assertEqual(self.git('--git-dir', str(self.mirror), 'show', head + ':result.txt'), 'initial')
        self.assertEqual(self.git('--git-dir', str(self.mirror), 'show', '-s', '--format=%an <%ae>', head),
                         'SovWorks Author <sovworks-author@localhost>')
        request = self.calls[0]
        self.assertEqual({k: request[k] for k in ('target_repo', 'target_branch', 'story_id')},
                         {'target_repo': OWNER + '/' + REPO, 'target_branch': BRANCH, 'story_id': STORY})
        self.assertEqual(request['select'], {'review_tier': 'top'})
        self.assertEqual(self.pr['head'], BRANCH)
        self.assertIn('Sov-Story-Id: ' + STORY, self.pr['body'].splitlines())
        self.assertIn('Sov-Author-Call-Id: ' + result['author_call_id'], self.pr['body'].splitlines())
        self.assertEqual(self.labels, {'sovworks-auto'})
        self.assertEqual(self.requests('POST', PR)[0][3]['Authorization'], 'token ' + TOKEN)
        self.assertEqual(self.requests('PUT', BACKLOG + STORY + '/status')[0][2]['status'], 'in_progress')
        self.assertEqual(len(self.pushes), 1)
        self.assert_revocations(2)
        self.assertEqual(self.rows(), [result['ledger_row']])
        row = self.rows()[0]
        self.assertEqual((row['action'], row['head_sha'], row['rework_round'], row['ok'], row['error_code']),
                         ('authored', head, 0, True, None))

    def test_path_policy_and_protected_pr_labels(self):
        self.init_git()
        marked = story(labels=['sovworks-auto', 'needs-mark-merge'])
        protected = ['.github/CODEOWNERS', '.sov-qa/settings', 'governance_pack/PROMPT.md',
                     'review_pack/PROMPT.md', 'sov_qa/review_job.py', 'sov_qa/run_job.py',
                     'sov_qa/author_job.py', 'sov_qa/pr_picker.py']
        for path in protected:
            with self.subTest(path=path):
                with self.assertRaisesRegex(author.AuthorJobError, '^protected_path_requires_mark_merge$'):
                    author.check_changed_paths([path], story=story())
                self.assertEqual(author.check_changed_paths([path], story=marked), [path])
        self.files = {'.github/workflows/ci.yml': 'fixture', '.github/workflows/space name': 'fixture'}
        with self.assertRaisesRegex(author.AuthorJobError, '^workflow_path_forbidden$'):
            author.run_story_authoring(marked, **self.options('workflow'))
        self.files = {'review_pack/PROMPT.md': 'fixture', 'sov_qa/review_job.py': '# fixture\n'}
        with self.assertRaisesRegex(author.AuthorJobError, '^protected_path_requires_mark_merge$'):
            author.run_story_authoring(story(), **self.options('protected-refused'))
        self.assertEqual(self.pushes, [])
        self.assertEqual(self.requests('POST', PR), [])
        result = author.run_story_authoring(marked, **self.options('protected-allowed'))
        head = self.assert_head(result)
        self.assertEqual(self.labels, {'needs-mark-merge'})
        self.assertEqual(self.git('--git-dir', str(self.mirror), 'show', head + ':review_pack/PROMPT.md'), 'fixture')
        self.assertEqual(self.git('--git-dir', str(self.mirror), 'show', head + ':sov_qa/review_job.py'), '# fixture')
        workspace = self.root / 'protected-allowed' / (REPO + '-' + STORY)
        path = 'review_pack/line\n -> name'
        (workspace / path).write_text('status fixture')
        self.assertEqual(author.get_changed_paths(workspace, runner=self.run_git), [path])
        with self.assertRaisesRegex(author.AuthorJobError, '^protected_path_requires_mark_merge$'):
            author.check_changed_paths([path])

    def test_traversal_git_metadata_and_symlink_escape(self):
        self.init_git()
        workspace = author.prepare_workspace(self.root, REPO, STORY,
                                             workspace_root=self.root / 'security', runner=self.run_git)
        outside = self.root / 'outside'
        outside.mkdir()
        sentinel = outside / 'sentinel'
        sentinel.write_text('outside')
        (workspace / 'escape').symlink_to(outside, target_is_directory=True)
        (workspace / 'leaf').symlink_to(sentinel)
        config = workspace / '.git' / 'config'
        original = config.read_bytes()
        for path in ('../pwn.py', '/etc/passwd', '.git/config', 'escape/sentinel', 'leaf'):
            for payload in ({'files': {path: 'changed'}},
                            {'edits': {path: [{'old': 'outside', 'new': 'changed'}]}}):
                with self.subTest(payload=payload):
                    with self.assertRaisesRegex(author.AuthorJobError, '^invalid_author_path$'):
                        author.apply_author_changes(workspace, payload)
        self.assertEqual(config.read_bytes(), original)
        self.assertEqual(sentinel.read_text(), 'outside')
        self.assertFalse((workspace.parent / 'pwn.py').exists())

    def rework(self, prev, workspace, **overrides):
        pr_data = dict(self.pr, labels=sorted(self.labels),
                       head={'ref': BRANCH, 'sha': prev['head_sha']})
        options = dict(self.options(workspace), pr_data=pr_data, github_token=TOKEN,
                       blocking_findings='fixture review findings')
        options.update(overrides)
        return author.run_rework_cycle(OWNER, REPO, 7, **options)

    def test_rework_pins_family_branch_and_parks_at_three(self):
        self.init_git()
        result = author.run_story_authoring(story(), **self.options('initial'))
        head = self.assert_head(result)
        decoy_call = 'd' * 32
        self.known_call_ids.add(decoy_call)
        self.family_by_call[decoy_call] = 'meta'
        self.attestation['family'] = 'openai'
        seen = {result['author_call_id']}
        for round_number in range(1, 4):
            with self.subTest(round=round_number):
                self.files = {'result.txt': 'round ' + str(round_number) + '\n'}
                preceding_call_id = result['author_call_id']
                self.family_by_call[preceding_call_id] = 'openai'
                self.pr = dict(self.pr, body='Sov-Story-Id: ' + STORY + '\nSov-Author-Call-Id: ' + decoy_call + '\n')
                request_count = len(self.server.requests)
                result = self.rework(result, 'rework-' + str(round_number))
                round_requests = self.server.requests[request_count:]
                attestation_path = '/v1/calls/' + preceding_call_id + '/attestation'
                decoy_path = '/v1/calls/' + decoy_call + '/attestation'
                attestation_indexes = [i for i, r in enumerate(round_requests)
                                       if r[:2] == ('GET', attestation_path)]
                post_indexes = [i for i, r in enumerate(round_requests)
                                if r[:2] == ('POST', '/v1/calls')]
                self.assertTrue(attestation_indexes)
                self.assertFalse([r for r in round_requests if r[:2] == ('GET', decoy_path)])
                self.assertEqual([r[1] for r in round_requests[:post_indexes[0]] if r[0] == 'GET' and r[1].startswith('/v1/calls/') and r[1].endswith('/attestation')], [attestation_path])
                self.assertEqual(len(post_indexes), 1)
                self.assertLess(attestation_indexes[0], post_indexes[0])
                self.assertEqual(round_requests[post_indexes[0]][2]['select'],
                                 {'review_tier': 'top', 'family': 'openai'})
                self.assertEqual((result['action'], result['rework_round']), ('reworked', round_number))
                self.assertEqual(self.calls[-1]['select'], {'review_tier': 'top', 'family': 'openai'})
                self.assertEqual(self.calls[-1]['target_branch'], BRANCH)
                self.assertEqual(self.calls[-1]['story_id'], STORY)
                cid = result['author_call_id']
                self.assertNotIn(cid, seen)
                seen.add(cid)
                head = self.assert_head(result, parent=head)
                self.assertIn('Sov-Author-Call-Id: ' + cid, self.pr['body'].splitlines())
        parked = self.rework(result, 'park', rework_rounds=0)
        self.assertEqual((parked['action'], parked['rework_round']), ('parked_max_rework', 3))
        self.assertEqual((len(self.calls), len(self.pushes)), (4, 4))
        self.assertEqual(self.labels, {'needs-mark'})
        self.assertEqual(len(self.requests('DELETE', LABELS + '/sovworks-auto')), 1)
        self.assertEqual(self.requests('PUT', BACKLOG + STORY + '/status')[-1][2]['status'], 'parked')
        rows = self.rows()
        self.assertEqual([row['action'] for row in rows], ['authored', 'rework', 'rework', 'rework', 'parked_max_rework'])
        self.assertEqual([row['rework_round'] for row in rows], [0, 1, 2, 3, 3])
        self.assertEqual((rows[-1]['error_code'], rows[-1]['ok']), ('max_rework_rounds', False))
        self.assert_revocations(9)

    def test_rework_refuses_branch_family_and_cap_overrides(self):
        self.init_git()
        result = author.run_story_authoring(story(), **self.options('initial'))
        with self.assertRaisesRegex(author.AuthorJobError, '^author_attestation_failed$'):
            self.rework(result, 'wrong-branch', branch='sovworks/different')
        with self.assertRaisesRegex(author.AuthorJobError, '^invalid_arguments$'):
            self.rework(result, 'cap', max_rework_rounds=4)
        self.attestation['family'] = 'different'
        with self.assertRaisesRegex(author.AuthorJobError, '^author_attestation_failed$'):
            self.rework(result, 'wrong-family', author_family=FAMILY)
        self.assertEqual(self.calls[-1]['select']['family'], FAMILY)
        self.assertEqual(len(self.pushes), 1)
        self.assertEqual(self.git('--git-dir', str(self.mirror), 'rev-parse', BRANCH), result['head_sha'])

    def test_deadman_thresholds_and_atomic_metrics(self):
        now = 100000
        self.assertEqual(author.evaluate_deadman_alerts(now=now, last_run_ts=now - 7200,
                         ready_stories_count=1, open_prs=[{'age_s': 86400}]), [])
        alerts = ['author_job_stalled', 'story_stuck_in_rework', 'pr_open_over_24h']
        self.assertEqual(author.evaluate_deadman_alerts(now=now, last_run_ts=now - 7201,
                         ready_stories_count=1, rework_stuck_stories=[STORY],
                         open_prs=[{'age_s': 86401}]), alerts)
        path = self.root / 'author.prom'
        path.write_text('old\n')
        original_replace = os.replace
        expected = ('sovworks_last_run_ts 92799.0\nsovworks_open_prs 1\n'
                    'sovworks_ready_stories_count 1.0\nsovworks_rework_stuck_stories 1\n'
                    'sovworks_active_alerts 3\n')
        stats = {'last_run_ts': now - 7201, 'ready_stories_count': 1,
                 'rework_stuck_stories': [STORY], 'open_prs': [{'age_s': 86401}]}

        def replace(source, destination):
            self.assertEqual(Path(destination), path)
            self.assertEqual(path.read_text(), 'old\n')
            self.assertEqual(Path(source).parent, path.parent)
            self.assertEqual(Path(source).read_text(), expected)
            original_replace(source, destination)

        with patch.object(author.time, 'time', return_value=now):
            with patch.object(author.os, 'replace', side_effect=replace) as replacement:
                self.assertEqual(author.write_prometheus_metrics(path, stats), path)
                replacement.assert_called_once()
            with patch.object(author.os, 'replace', side_effect=OSError('fixture failure')):
                with self.assertRaisesRegex(author.AuthorJobError, '^metrics_write_failed$'):
                    author.write_prometheus_metrics(path, {})
        self.assertEqual(path.read_text(), expected)
        self.assertEqual(list(self.root.glob('author.prom.*')), [])

    def test_cli_dry_run_fixed_json_no_side_effects(self):
        out, err = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, {'SOVWORKS_AGILE_TOKEN': AGILE, 'SOV_AGENT_TOKEN': AGENT}):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                status = author.main(['--dry-run', '--repos', 'sov-qa,sov-agent',
                                      '--agile-url', self.url, '--agent-url', self.url])
        self.assertEqual(status, 0)
        self.assertEqual(json.loads(out.getvalue()), {'ok': True, 'dry_run': True,
                         'error_code': None, 'step': None, 'owner': OWNER,
                         'repos': ['sov-qa', 'sov-agent'], 'selected': 0, 'authored': 0,
                         'rework': 0, 'parked': 0, 'max_rework_rounds': 3})
        self.assertEqual(err.getvalue(), '')
        self.assertEqual(self.server.requests, [])
        self.assertNotIn(AGILE, out.getvalue())
        self.assertNotIn(AGENT, out.getvalue())


if __name__ == '__main__':
    unittest.main()
