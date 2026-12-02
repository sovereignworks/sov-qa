import copy
import io
import json
import os
import tempfile
import traceback
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from sov_qa import auto_merge_gate as g

SHA = 'A' * 40
LOWER_SHA = 'a' * 40
REPO = 'octo/widgets'
GOOD_FILES = ['src/app.py']


def recorder(calls):
    def fake(url, payload, headers):
        calls.append((url, payload, headers))
        return {}
    return fake


class FamilyAndShaTests(unittest.TestCase):
    def test_normalize_family_aliases(self):
        cases = [('codex', 'openai'), ('OpenAI', 'openai'), ('GPT', 'openai'), ('muse', 'meta'), ('Meta', 'meta'), ('agy', 'google'), ('Gemini', 'google'), ('Neon', 'google'), ('claude-code', 'anthropic'), ('Claude', 'anthropic'), ('grok-build', 'xai'), ('xAI', 'xai'), ('GLM', 'zhipu'), ('Alibaba', 'qwen')]
        for alias, expected in cases:
            with self.subTest(alias=alias):
                self.assertEqual(g.normalize_family(alias), expected)
                self.assertEqual(g.normalize_family('  ' + alias + '  '), expected)

    def test_normalize_family_unknown_and_empty(self):
        for bad in ('', '   ', 'unknown-family', None, 123, 'open-ai'):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    g.normalize_family(bad)

    def test_validate_head_sha_accepts_exact_40_hex(self):
        self.assertEqual(g.validate_head_sha(SHA), LOWER_SHA)
        self.assertEqual(g.validate_head_sha('0123456789abcdefABCDEF0123456789abcdef01'), '0123456789abcdefabcdef0123456789abcdef01')

    def test_validate_head_sha_rejects_non_exact_values(self):
        for bad in ('a' * 39, 'a' * 41, 'main', 'g' * 40, 'z' * 40, '', 'HEAD', None, 123, 'a' * 40 + '\n'):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    g.validate_head_sha(bad)


class EligibilityTests(unittest.TestCase):
    def test_eligible_for_ordinary_files(self):
        result = g.check_auto_merge_eligible(REPO, GOOD_FILES)
        self.assertTrue(result['eligible'])
        self.assertEqual(result['reasons'], [])

    def test_excluded_repos_paths_and_traversal(self):
        cases = [('octo/sov-qa', GOOD_FILES), ('octo/SOV-QA', GOOD_FILES), (REPO, ['.github/workflows/ci.yml']), (REPO, ['.github']), (REPO, ['./.github/workflows/ci.yml']), (REPO, ['.sov-qa/approved-behaviour-changes']), (REPO, ['sov_qa/auto_merge_gate.py']), (REPO, ['sov_qa']), (REPO, ['rules/security.yml']), (REPO, ['rules']), (REPO, ['CODEOWNERS']), (REPO, ['docs/CODEOWNERS']), (REPO, ['../secret.py']), (REPO, ['src/../.github/x']), (REPO, ['/etc/passwd']), (REPO, ['src\\evil.py']), (REPO, ['C:/evil.py']), (REPO, ['C:\\evil.py']), (REPO, ['']), (REPO, ['.']), (REPO, [None]), (REPO, [123])]
        for repo, files in cases:
            with self.subTest(repo=repo, files=files):
                result = g.check_auto_merge_eligible(repo, files)
                self.assertFalse(result['eligible'])
                self.assertTrue(result['reasons'])

    def test_empty_changed_files_and_permission_change_refused(self):
        self.assertFalse(g.check_auto_merge_eligible(REPO, [])['eligible'])
        self.assertFalse(g.check_auto_merge_eligible(REPO, None)['eligible'])
        self.assertIn('ruleset_or_permission_change', g.check_auto_merge_eligible(REPO, GOOD_FILES, ruleset_or_permission_change=True)['reasons'])
        self.assertIn('excluded_repo_sov_qa', g.check_auto_merge_eligible('octo/sov-qa', GOOD_FILES)['reasons'])

    def test_invalid_repo_and_invalid_changed_files_type(self):
        for bad in ('', 'noslash', 'a/b/c', 'a//b', '../a/b', 'a b/c', 'a/', '/b', None, 123):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    g.check_auto_merge_eligible(bad, GOOD_FILES)
        with self.assertRaises(ValueError):
            g.check_auto_merge_eligible(REPO, 'src/app.py')


class GuardedStatusTests(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.post = recorder(self.calls)

    def test_verify_rm_success_only_for_meets_bar(self):
        result = g.post_verify_rm_status(REPO, SHA, GOOD_FILES, 'meets-bar', post_fn=self.post, token_file=None)
        self.assertTrue(result['posted'])
        self.assertEqual(self.calls[0][1]['state'], 'success')
        self.assertEqual(self.calls[0][1]['context'], 'verify/rm')
        self.assertEqual(self.calls[0][0], 'https://api.github.com/repos/' + REPO + '/statuses/' + LOWER_SHA)

    def test_verify_rm_rework_and_no_go_post_failure(self):
        for verdict in ('rework', 'no-go', 'REQUEST_CHANGES', 'anything-else'):
            self.calls.clear()
            with self.subTest(verdict=verdict):
                result = g.post_verify_rm_status(REPO, LOWER_SHA, GOOD_FILES, verdict, post_fn=self.post)
                self.assertTrue(result['posted'])
                self.assertEqual(self.calls[0][1]['state'], 'failure')

    def test_verify_rm_empty_or_invalid_verdict_never_posts(self):
        for bad in ('', None, 123):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    g.post_verify_rm_status(REPO, LOWER_SHA, GOOD_FILES, bad, post_fn=self.post)
                self.assertEqual(self.calls, [])

    def test_verify_rm_exclusions_never_post(self):
        cases = [('octo/sov-qa', GOOD_FILES, False), (REPO, ['.github/x'], False), (REPO, ['.sov-qa/approved-behaviour-changes'], False), (REPO, ['sov_qa/x.py'], False), (REPO, ['rules/x'], False), (REPO, ['CODEOWNERS'], False), (REPO, ['../x'], False), (REPO, [], False), (REPO, GOOD_FILES, True)]
        for repo, files, change in cases:
            with self.subTest(repo=repo, files=files, change=change):
                with self.assertRaises(PermissionError):
                    g.post_verify_rm_status(repo, LOWER_SHA, files, 'meets-bar', ruleset_or_permission_change=change, post_fn=self.post)
                self.assertEqual(self.calls, [])

    def test_cross_family_success_and_failure_states(self):
        result = g.post_cross_family_status(REPO, LOWER_SHA, GOOD_FILES, code_author_family='codex', reviewer_family='muse', verdict='APPROVE', post_fn=self.post)
        self.assertTrue(result['posted'])
        self.assertEqual(self.calls[-1][1]['state'], 'success')
        self.assertEqual(self.calls[-1][1]['context'], 'review/cross-family')
        for verdict in ('REQUEST_CHANGES', 'REJECT'):
            self.calls.clear()
            with self.subTest(verdict=verdict):
                g.post_cross_family_status(REPO, LOWER_SHA, GOOD_FILES, code_author_family='OpenAI', reviewer_family='Meta', verdict=verdict, post_fn=self.post)
                self.assertEqual(self.calls[0][1]['state'], 'failure')

    def test_cross_family_invalid_verdict_never_posts(self):
        for bad in ('', 'approve', 'APPROVED', 'meets-bar', None, 123):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    g.post_cross_family_status(REPO, LOWER_SHA, GOOD_FILES, code_author_family='codex', reviewer_family='muse', verdict=bad, post_fn=self.post)
                self.assertEqual(self.calls, [])

    def test_same_family_spoofing_forbidden_for_code_author(self):
        pairs = [('codex', 'OpenAI'), ('muse', 'Meta'), ('agy', 'Google'), ('agy', 'Gemini'), ('agy', 'Neon'), ('claude-code', 'Anthropic'), ('grok-build', 'xAI'), ('gpt', 'chatgpt')]
        for code, reviewer in pairs:
            with self.subTest(code=code, reviewer=reviewer):
                with self.assertRaises(PermissionError) as caught:
                    g.post_cross_family_status(REPO, LOWER_SHA, GOOD_FILES, code_author_family=code, reviewer_family=reviewer, verdict='APPROVE', post_fn=self.post)
                self.assertIn('same_family_review_forbidden', str(caught.exception))
                self.assertEqual(self.calls, [])

    def test_same_family_spoofing_forbidden_for_test_author(self):
        with self.assertRaises(PermissionError) as caught:
            g.post_cross_family_status(REPO, LOWER_SHA, ['tests/test_app.py'], code_author_family='muse', test_author_family='codex', reviewer_family='OpenAI', verdict='APPROVE', post_fn=self.post)
        self.assertIn('same_family_review_forbidden', str(caught.exception))
        self.assertEqual(self.calls, [])

    def test_unknown_or_empty_family_never_posts(self):
        kwargs_list = [dict(code_author_family='', reviewer_family='muse'), dict(code_author_family='codex', reviewer_family='unknown'), dict(code_author_family='codex', test_author_family='???', reviewer_family='muse')]
        for kwargs in kwargs_list:
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError):
                    g.post_cross_family_status(REPO, LOWER_SHA, GOOD_FILES, verdict='APPROVE', post_fn=self.post, **kwargs)
                self.assertEqual(self.calls, [])

    def test_test_author_family_required_for_test_files(self):
        for files in (['tests/test_app.py'], ['tests/helper.py'], ['tests/conftest.py'], ['src/test_helper.py'], ['src/helper_test.py']):
            with self.subTest(files=files):
                with self.assertRaises(ValueError) as caught:
                    g.post_cross_family_status(REPO, LOWER_SHA, files, code_author_family='codex', reviewer_family='muse', verdict='APPROVE', post_fn=self.post)
                self.assertIn('test_author_family_required', str(caught.exception))
                self.assertEqual(self.calls, [])

    def test_root_conftest_requires_test_author_and_forbids_same_family(self):
        with self.assertRaises(ValueError) as caught:
            g.post_cross_family_status(REPO, LOWER_SHA, ['conftest.py'], code_author_family='codex', reviewer_family='muse', verdict='APPROVE', post_fn=self.post)
        self.assertEqual(str(caught.exception), 'test_author_family_required')
        self.assertEqual(self.calls, [])
        with self.assertRaises(PermissionError) as caught:
            g.post_cross_family_status(REPO, LOWER_SHA, ['conftest.py'], code_author_family='muse', test_author_family='codex', reviewer_family='OpenAI', verdict='APPROVE', post_fn=self.post)
        self.assertEqual(str(caught.exception), 'same_family_review_forbidden')
        self.assertEqual(self.calls, [])

    def test_test_author_not_required_for_non_test_files(self):
        result = g.post_cross_family_status(REPO, LOWER_SHA, ['src/app.py', 'docs/guide.md'], code_author_family='codex', reviewer_family='claude-code', verdict='APPROVE', post_fn=self.post)
        self.assertTrue(result['posted'])
        self.assertEqual(len(self.calls), 1)

    def test_cross_family_exclusions_never_post(self):
        for files in (['.github'], ['.sov-qa/approved-behaviour-changes'], ['sov_qa/x.py'], ['rules/x'], ['a/CODEOWNERS'], ['..\\x'], []):
            with self.subTest(files=files):
                with self.assertRaises(PermissionError):
                    g.post_cross_family_status(REPO, LOWER_SHA, files, code_author_family='codex', reviewer_family='muse', verdict='APPROVE', post_fn=self.post)
                self.assertEqual(self.calls, [])
        with self.assertRaises(PermissionError):
            g.post_cross_family_status(REPO, LOWER_SHA, GOOD_FILES, code_author_family='codex', reviewer_family='muse', verdict='APPROVE', ruleset_or_permission_change=True, post_fn=self.post)
        self.assertEqual(self.calls, [])

    def test_invalid_head_sha_repo_and_target_url_never_post(self):
        for sha in ('abc', 'main', 'g' * 40, 'a' * 39):
            with self.subTest(sha=sha):
                with self.assertRaises(ValueError):
                    g.post_verify_rm_status(REPO, sha, GOOD_FILES, 'meets-bar', post_fn=self.post)
                self.assertEqual(self.calls, [])
        with self.assertRaises(ValueError):
            g.post_verify_rm_status('bad repo', LOWER_SHA, GOOD_FILES, 'meets-bar', post_fn=self.post)
        self.assertEqual(self.calls, [])
        for url in ('http://example.com/x', 'ftp://example.com/x', 'https://exa mple.com', '', 'example.com'):
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    g.post_verify_rm_status(REPO, LOWER_SHA, GOOD_FILES, 'meets-bar', target_url=url, post_fn=self.post)
                self.assertEqual(self.calls, [])

    def test_valid_https_target_url_is_included(self):
        g.post_verify_rm_status(REPO, LOWER_SHA, GOOD_FILES, 'meets-bar', target_url='https://example.com/run/1', post_fn=self.post)
        self.assertEqual(self.calls[0][1]['target_url'], 'https://example.com/run/1')
        self.assertEqual(self.calls[0][1]['state'], 'success')

    def test_dry_run_posts_nothing_and_skips_token(self):
        result = g.post_verify_rm_status(REPO, LOWER_SHA, GOOD_FILES, 'meets-bar', token_file='/nonexistent/token', post_fn=self.post, dry_run=True)
        self.assertFalse(result['posted'])
        self.assertTrue(result['dry_run'])
        self.assertEqual(self.calls, [])


class EnableAutoMergeTests(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.graphql = recorder(self.calls)

    def test_enable_binds_head_sha_and_squash(self):
        result = g.enable_pr_auto_merge(REPO, 'PR_node_1', SHA, GOOD_FILES, graphql_fn=self.graphql)
        variables = self.calls[0][1]['variables']
        query = self.calls[0][1]['query']
        self.assertTrue(result['posted'])
        self.assertEqual(variables['expectedHeadOid'], LOWER_SHA)
        self.assertEqual(variables['mergeMethod'], 'SQUASH')
        self.assertEqual(variables['pullRequestId'], 'PR_node_1')
        self.assertIn('enablePullRequestAutoMerge', query)
        self.assertIn('expectedHeadOid: $expectedHeadOid', query)
        self.assertIn('mergeMethod: $mergeMethod', query)
        self.assertIn('pullRequestId: $pullRequestId', query)

    def test_enable_exclusions_never_call_graphql(self):
        cases = [('octo/sov-qa', GOOD_FILES, False), (REPO, ['.github/workflows/x.yml'], False), (REPO, ['.sov-qa/approved-behaviour-changes'], False), (REPO, ['sov_qa/x.py'], False), (REPO, ['rules/x'], False), (REPO, ['CODEOWNERS'], False), (REPO, ['/abs.py'], False), (REPO, [], False), (REPO, GOOD_FILES, True)]
        for repo, files, change in cases:
            with self.subTest(repo=repo, files=files, change=change):
                with self.assertRaises(PermissionError):
                    g.enable_pr_auto_merge(repo, 'PR_1', LOWER_SHA, files, ruleset_or_permission_change=change, graphql_fn=self.graphql)
                self.assertEqual(self.calls, [])

    def test_enable_invalid_sha_and_pr_node_id_never_call(self):
        for sha in ('main', 'a' * 7, 'h' * 40, ''):
            with self.subTest(sha=sha):
                with self.assertRaises(ValueError):
                    g.enable_pr_auto_merge(REPO, 'PR_1', sha, GOOD_FILES, graphql_fn=self.graphql)
                self.assertEqual(self.calls, [])
        for node in ('', '   ', None, 123):
            with self.subTest(node=node):
                with self.assertRaises(ValueError):
                    g.enable_pr_auto_merge(REPO, node, LOWER_SHA, GOOD_FILES, graphql_fn=self.graphql)
                self.assertEqual(self.calls, [])

    def test_enable_dry_run_calls_nothing(self):
        result = g.enable_pr_auto_merge(REPO, 'PR_1', LOWER_SHA, GOOD_FILES, graphql_fn=self.graphql, dry_run=True)
        self.assertFalse(result['posted'])
        self.assertEqual(result['payload']['variables']['mergeMethod'], 'SQUASH')
        self.assertEqual(self.calls, [])


class TokenFileTests(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.post = recorder(self.calls)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def _token(self, name, content, mode):
        path = os.path.join(self.tmp.name, name)
        with open(path, 'w', encoding='utf-8') as handle:
            handle.write(content)
        os.chmod(path, mode)
        return path

    def test_0400_token_accepted_and_never_returned(self):
        path = self._token('tok', 'tok-secret-123', 0o400)
        result = g.post_verify_rm_status(REPO, LOWER_SHA, GOOD_FILES, 'meets-bar', token_file=path, post_fn=self.post)
        self.assertTrue(result['posted'])
        self.assertEqual(self.calls[0][2]['Authorization'], 'Bear' + 'er ' + 'tok-secret-123')
        self.assertNotIn('tok-secret-123', json.dumps(result))
        self.assertNotIn('tok-secret-123', json.dumps(self.calls[0][1]))

    def test_token_not_leaked_on_transport_error(self):
        secret_token = 'tok-secret-transport-123'
        path = self._token('tok-transport', secret_token, 0o400)
        error = urllib.error.URLError('boom ' + secret_token)
        fake_opener = mock.Mock()
        fake_opener.open.side_effect = error
        with mock.patch.object(urllib.request, 'urlopen', side_effect=error), mock.patch.object(urllib.request, 'build_opener', return_value=fake_opener):
            with self.assertRaises(RuntimeError) as ctx:
                g.post_verify_rm_status(REPO, LOWER_SHA, GOOD_FILES, 'meets-bar', token_file=path)
        self.assertEqual(str(ctx.exception), 'github_request_failed')
        self.assertNotIn(secret_token, str(ctx.exception))
        self.assertNotIn(secret_token, repr(ctx.exception))
        self.assertNotIn(secret_token, ''.join(traceback.format_exception(ctx.exception)))

    def test_loose_token_modes_refused_and_never_post(self):
        for mode in (0o644, 0o640, 0o600, 0o444, 0o777):
            path = self._token('tok' + oct(mode), 'tok-secret-123', mode)
            with self.subTest(mode=oct(mode)):
                with self.assertRaises(PermissionError) as caught:
                    g.post_verify_rm_status(REPO, LOWER_SHA, GOOD_FILES, 'meets-bar', token_file=path, post_fn=self.post)
                self.assertNotIn('tok-secret-123', str(caught.exception))
                self.assertEqual(self.calls, [])

    def test_symlink_token_refused_and_never_post(self):
        target = self._token('real-tok', 'tok-secret-123', 0o400)
        link = os.path.join(self.tmp.name, 'link-tok')
        os.symlink(target, link)
        with self.assertRaises(PermissionError) as caught:
            g.post_verify_rm_status(REPO, LOWER_SHA, GOOD_FILES, 'meets-bar', token_file=link, post_fn=self.post)
        self.assertNotIn('tok-secret-123', str(caught.exception))
        self.assertEqual(self.calls, [])

    def test_non_regular_and_invalid_token_refused(self):
        with self.assertRaises(PermissionError):
            g.post_verify_rm_status(REPO, LOWER_SHA, GOOD_FILES, 'meets-bar', token_file=self.tmp.name, post_fn=self.post)
        self.assertEqual(self.calls, [])
        empty = self._token('empty', '', 0o400)
        with self.assertRaises(ValueError):
            g.post_verify_rm_status(REPO, LOWER_SHA, GOOD_FILES, 'meets-bar', token_file=empty, post_fn=self.post)
        self.assertEqual(self.calls, [])
        spaced = self._token('spaced', 'tok secret', 0o400)
        with self.assertRaises(ValueError) as caught:
            g.post_verify_rm_status(REPO, LOWER_SHA, GOOD_FILES, 'meets-bar', token_file=spaced, post_fn=self.post)
        self.assertNotIn('tok secret', str(caught.exception))


class RulesetPatchTests(unittest.TestCase):
    def _existing(self):
        return {'name': 'ci-required', 'target': 'branch', 'enforcement': 'active', 'rules': [{'type': 'required_status_checks', 'parameters': {'strict_required_status_checks_policy': True, 'required_status_checks': [{'context': 'test-pg17'}, {'context': 'test'}]}}]}

    def test_patch_preserves_and_adds_without_duplicates(self):
        existing = self._existing()
        existing['rules'][0]['parameters']['required_status_checks'] += [{'context': 'verify/rm'}, {'context': 'verify/rm'}]
        snapshot = copy.deepcopy(existing)
        patch = g.build_ci_required_ruleset_patch(REPO, existing, status_integration_id=98765)
        contexts = [c['context'] for c in patch['rules'][0]['parameters']['required_status_checks']]
        self.assertEqual(contexts, ['test-pg17', 'test', 'verify/rm', 'review/cross-family'])
        self.assertEqual(existing, snapshot)
        self.assertIsNot(patch, existing); self.assertEqual({c['context']: c.get('integration_id') for c in patch['rules'][0]['parameters']['required_status_checks']}, {'test-pg17': None, 'test': None, 'verify/rm': 98765, 'review/cross-family': 98765})

    def test_patch_preserves_unrelated_rules_and_existing_parameters(self):
        existing = {'name': 'ci-required', 'target': 'branch', 'enforcement': 'active', 'rules': [{'type': 'deletion'}, {'type': 'required_status_checks', 'parameters': {'strict_required_status_checks_policy': False, 'do_not_enforce_on_create': True, 'required_status_checks': [{'context': 'test', 'integration_id': 15368}]}}]}
        snapshot = copy.deepcopy(existing)
        patch = g.build_ci_required_ruleset_patch(REPO, existing, status_integration_id=98765)
        self.assertEqual(existing, snapshot)
        self.assertIn({'type': 'deletion'}, patch['rules'])
        status_rules = [r for r in patch['rules'] if r.get('type') == 'required_status_checks']
        self.assertEqual(len(status_rules), 1)
        parameters = status_rules[0]['parameters']
        self.assertIs(parameters['strict_required_status_checks_policy'], False)
        self.assertIs(parameters['do_not_enforce_on_create'], True)
        by_context = {c['context']: c for c in parameters['required_status_checks']}
        self.assertEqual(by_context['test']['integration_id'], 15368)
        self.assertEqual(by_context['test']['context'], 'test')
        self.assertEqual((by_context['review/cross-family']['integration_id'], by_context['verify/rm']['integration_id']), (98765, 98765))

    def test_patch_preserves_existing_check_integration_id_with_override(self):
        existing = {'name': 'ci-required', 'rules': [{'type': 'deletion'}, {'type': 'required_status_checks', 'parameters': {'strict_required_status_checks_policy': True, 'do_not_enforce_on_create': False, 'required_status_checks': [{'context': 'verify/rm', 'integration_id': 15368}]}}]}
        patch = g.build_ci_required_ruleset_patch(REPO, existing, status_integration_id=98765)
        self.assertIn({'type': 'deletion'}, patch['rules'])
        parameters = [r for r in patch['rules'] if r.get('type') == 'required_status_checks'][0]['parameters']
        by_context = {c['context']: c for c in parameters['required_status_checks']}
        self.assertEqual((by_context['verify/rm']['integration_id'], by_context['review/cross-family']['integration_id']), (98765, 98765))
        self.assertIs(parameters['do_not_enforce_on_create'], False)

    def test_patch_creates_status_rule_when_missing(self):
        patch = g.build_ci_required_ruleset_patch(REPO, {'name': 'ci-required', 'rules': []}, status_integration_id=98765)
        checks = patch['rules'][0]['parameters']['required_status_checks']
        self.assertEqual([c['context'] for c in checks], ['review/cross-family', 'verify/rm'])
        self.assertTrue(all(c['integration_id'] == 98765 for c in checks))

    def test_patch_refuses_sov_qa_and_invalid_ruleset(self):
        with self.assertRaises(PermissionError):
            g.build_ci_required_ruleset_patch('octo/sov-qa', self._existing(), status_integration_id=98765)
        for bad in ({}, {'name': 'other'}, 'nope', None):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    g.build_ci_required_ruleset_patch(REPO, bad, status_integration_id=98765)
        with self.assertRaises(ValueError):
            g.build_ci_required_ruleset_patch('bad repo', self._existing(), status_integration_id=98765)
        with self.assertRaises(TypeError):
            g.build_ci_required_ruleset_patch(REPO, self._existing())
        for bad in (None, False, True, 0, -1, '98765'):
            with self.subTest(bad=bad), self.assertRaises(ValueError) as caught:
                g.build_ci_required_ruleset_patch(REPO, self._existing(), status_integration_id=bad)
            self.assertEqual(str(caught.exception), 'status_integration_id_required')


class CliTests(unittest.TestCase):
    def _run(self, argv):
        out = io.StringIO()
        with redirect_stdout(out):
            code = g.main(argv)
        return code, json.loads(out.getvalue())

    def test_cli_check_eligible(self):
        code, data = self._run(['check-eligible', '--repo', REPO, '--changed-file', 'src/app.py'])
        self.assertEqual(code, 0)
        self.assertTrue(data['eligible'])
        code, data = self._run(['check-eligible', '--repo', REPO, '--changed-file', '.github/x'])
        self.assertEqual(code, 0)
        self.assertFalse(data['eligible'])

    def test_cli_post_verify_rm_dry_run(self):
        with mock.patch.object(urllib.request, 'urlopen') as urlopen_spy:
            code, data = self._run(['post-verify-rm', '--repo', REPO, '--changed-file', 'src/app.py', '--head-sha', LOWER_SHA, '--verdict', 'meets-bar', '--dry-run'])
        urlopen_spy.assert_not_called()
        self.assertEqual(code, 0)
        self.assertFalse(data['posted'])
        self.assertTrue(data['dry_run'])

    def test_cli_post_cross_family_dry_run(self):
        with mock.patch.object(urllib.request, 'urlopen') as urlopen_spy:
            code, data = self._run(['post-cross-family', '--repo', REPO, '--changed-file', 'src/app.py', '--head-sha', LOWER_SHA, '--verdict', 'APPROVE', '--code-author-family', 'codex', '--reviewer-family', 'muse', '--dry-run'])
        urlopen_spy.assert_not_called()
        self.assertEqual(code, 0)
        self.assertFalse(data['posted'])
        self.assertEqual(data['payload']['context'], 'review/cross-family')

    def test_cli_enable_auto_merge_dry_run(self):
        with mock.patch.object(urllib.request, 'urlopen') as urlopen_spy:
            code, data = self._run(['enable-auto-merge', '--repo', REPO, '--changed-file', 'src/app.py', '--head-sha', SHA, '--pr-node-id', 'PR_1', '--dry-run'])
        urlopen_spy.assert_not_called()
        self.assertEqual(code, 0)
        self.assertFalse(data['posted'])
        self.assertEqual(data['payload']['variables']['expectedHeadOid'], LOWER_SHA)

    def test_cli_ruleset_patch(self):
        existing = {'name': 'ci-required', 'rules': [{'type': 'required_status_checks', 'parameters': {'required_status_checks': [{'context': 'ci', 'integration_id': 12345}, {'context': 'test'}]}}]}
        code, data = self._run(['ruleset-patch', '--repo', REPO, '--existing-ruleset', json.dumps(existing), '--status-integration-id', '98765'])
        contexts = [c['context'] for c in data['rules'][0]['parameters']['required_status_checks']]
        self.assertEqual(code, 0)
        self.assertEqual(contexts, ['ci', 'test', 'review/cross-family', 'verify/rm']); self.assertEqual({c['context']: c.get('integration_id') for c in data['rules'][0]['parameters']['required_status_checks']}, {'ci': 12345, 'test': None, 'review/cross-family': 98765, 'verify/rm': 98765})
        for argv in (['ruleset-patch', '--repo', REPO, '--existing-ruleset', json.dumps(existing)], ['ruleset-patch', '--repo', REPO, '--existing-ruleset', json.dumps(existing), '--status-integration-id', '0']):
            with self.subTest(argv=argv):
                code, data = self._run(argv)
                self.assertEqual(code, 1)
                self.assertIn('error', data)

    def test_cli_token_not_leaked_on_transport_error(self):
        secret_token = 'tok-secret-cli-123'
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'tok')
            with open(path, 'w', encoding='utf-8') as handle:
                handle.write(secret_token)
            os.chmod(path, 0o400)
            error = urllib.error.URLError('boom ' + secret_token)
            fake_opener = mock.Mock()
            fake_opener.open.side_effect = error
            out = io.StringIO()
            err = io.StringIO()
            with mock.patch.object(urllib.request, 'urlopen', side_effect=error), mock.patch.object(urllib.request, 'build_opener', return_value=fake_opener), redirect_stdout(out), redirect_stderr(err):
                code = g.main(['post-verify-rm', '--repo', REPO, '--changed-file', 'src/app.py', '--head-sha', LOWER_SHA, '--verdict', 'meets-bar', '--token-file', path])
        self.assertEqual(code, 1)
        self.assertIn('auto_merge_gate_failed', out.getvalue())
        self.assertNotIn(secret_token, out.getvalue())
        self.assertNotIn(secret_token, err.getvalue())
        self.assertNotIn(secret_token, out.getvalue() + err.getvalue())

    def test_cli_token_not_leaked_on_token_file_error(self):
        secret_token = 'tok-secret-cli-file-123'
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'tok')
            with open(path, 'w', encoding='utf-8') as handle:
                handle.write(secret_token)
            os.chmod(path, 0o644)
            out = io.StringIO()
            err = io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = g.main(['post-verify-rm', '--repo', REPO, '--changed-file', 'src/app.py', '--head-sha', LOWER_SHA, '--verdict', 'meets-bar', '--token-file', path])
        self.assertEqual(code, 1)
        self.assertIn('auto_merge_gate_failed', out.getvalue())
        self.assertNotIn(secret_token, out.getvalue())
        self.assertNotIn(secret_token, err.getvalue())

    def test_cli_excluded_and_invalid_fail_closed(self):
        code, data = self._run(['post-verify-rm', '--repo', REPO, '--changed-file', '.github/x', '--head-sha', LOWER_SHA, '--verdict', 'meets-bar', '--dry-run'])
        self.assertEqual(code, 1)
        self.assertIn('error', data)
        code, data = self._run(['check-eligible'])
        self.assertEqual(code, 1)
        self.assertIn('error', data)


if __name__ == '__main__':
    unittest.main()
