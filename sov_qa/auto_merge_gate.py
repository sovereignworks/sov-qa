"""Fail-closed GitHub auto-merge gates using only the standard library."""

import argparse
import copy
import json
import os
import re
import stat
import sys
import urllib.error
import urllib.parse
import urllib.request


_FAMILIES = {
    alias: family
    for family, aliases in {
        'openai': ('openai', 'codex', 'gpt', 'chatgpt'),
        'meta': ('meta', 'muse'),
        'google': ('google', 'gemini', 'agy', 'neon'),
        'anthropic': ('anthropic', 'claude', 'claude-code'),
        'xai': ('xai', 'grok', 'grok-build'),
        'deepseek': ('deepseek',),
        'zhipu': ('zhipu', 'glm'),
        'qwen': ('qwen', 'alibaba'),
    }.items()
    for alias in aliases
}


def normalize_family(name: str) -> str:
    if isinstance(name, str):
        family = _FAMILIES.get(name.strip().lower())
        if family:
            return family
    raise ValueError('unknown_model_family')


def validate_head_sha(sha: str) -> str:
    if not isinstance(sha, str) or not re.fullmatch(r'[0-9a-fA-F]{40}', sha):
        raise ValueError('invalid_head_sha')
    return sha.lower()


def _validate_repo(repo):
    if (not isinstance(repo, str) or '..' in repo or
            not re.fullmatch(r'[A-Za-z0-9_-][A-Za-z0-9_.-]*/[A-Za-z0-9_-][A-Za-z0-9_.-]*', repo)):
        raise ValueError('invalid_repo')


def check_auto_merge_eligible(repo: str, changed_files, *,
                              ruleset_or_permission_change=False) -> dict:
    _validate_repo(repo)
    reasons = []
    if repo.split('/')[1].lower() == 'sov-qa':
        reasons.append('excluded_repo_sov_qa')
    if ruleset_or_permission_change:
        reasons.append('ruleset_or_permission_change')
    files = _files(changed_files)
    if not files:
        reasons.append('no_changed_files')
    for path in files:
        invalid = not isinstance(path, str)
        if not invalid:
            invalid = (not path or path.startswith('/') or '..' in path or
                       '\\' in path or bool(re.match(r'^[A-Za-z]:', path)) or
                       any(ord(c) < 32 for c in path))
            parts = [p for p in path.split('/') if p not in ('', '.')]
            invalid = invalid or not parts or parts[0] in ('.github', 'sov_qa', 'rules')
            invalid = invalid or (bool(parts) and parts[-1] == 'CODEOWNERS')
        if invalid:
            reasons.append('excluded_path:' + str(path))
    return {'eligible': not reasons, 'reasons': reasons}


def _files(changed_files):
    if changed_files is None:
        return []
    if isinstance(changed_files, (str, bytes)):
        raise ValueError('invalid_changed_files')
    try:
        return list(changed_files)
    except TypeError:
        raise ValueError('invalid_changed_files') from None


def _guard(repo, head_sha, changed_files, change):
    sha = validate_head_sha(head_sha)
    files = _files(changed_files)
    result = check_auto_merge_eligible(repo, files, ruleset_or_permission_change=change)
    if not result['eligible']:
        raise PermissionError('auto_merge_excluded: ' + ','.join(result['reasons']))
    return sha, files


def _token(token_file):
    if token_file is None:
        raise ValueError('token_file_required')
    fd = None
    try:
        before = os.lstat(token_file)
        if not stat.S_ISREG(before.st_mode) or stat.S_IMODE(before.st_mode) != 0o400:
            raise PermissionError('insecure_token_file')
        flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
        fd = os.open(token_file, flags)
        after = os.fstat(fd)
        if (not stat.S_ISREG(after.st_mode) or stat.S_IMODE(after.st_mode) != 0o400 or
                (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino)):
            raise PermissionError('insecure_token_file')
        with os.fdopen(fd, encoding='utf-8') as stream:
            fd = None
            value = stream.read(16385).strip()
        if not value or len(value) > 16384 or any(c.isspace() for c in value):
            raise ValueError('invalid_token_file')
        return value
    except PermissionError:
        raise PermissionError('insecure_token_file') from None
    except (OSError, UnicodeError):
        raise ValueError('invalid_token_file') from None
    finally:
        if fd is not None:
            os.close(fd)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _send(url, payload, token_file, callback, dry_run, graphql=False):
    result = {'posted': False, 'dry_run': bool(dry_run), 'url': url, 'payload': payload}
    if dry_run:
        return result
    headers = {'Accept': 'application/vnd.github+json',
               'Content-Type': 'application/json', 'User-Agent': 'sov-qa-auto-merge-gate'}
    if token_file is not None or callback is None:
        headers['Authorization'] = 'Bear' + 'er ' + _token(token_file)
    try:
        if callback is not None:
            response = callback(url, payload, headers)
        else:
            request = urllib.request.Request(url, data=json.dumps(payload).encode('utf-8'),
                                             headers=headers, method='POST')
            with urllib.request.build_opener(_NoRedirect()).open(request, timeout=30) as handle:
                response = json.load(handle)
    except Exception:
        raise RuntimeError('github_request_failed') from None
    if graphql and isinstance(response, dict) and response.get('errors'):
        raise RuntimeError('github_graphql_failed') from None
    result['posted'] = True
    return result


def _status_payload(state, context, verdict, description, target_url):
    if description is not None and not isinstance(description, str):
        raise ValueError('invalid_description')
    payload = {'state': state, 'context': context,
               'description': (verdict if description is None else description)[:140]}
    if target_url is not None:
        try:
            parsed = urllib.parse.urlsplit(target_url)
            valid = (isinstance(target_url, str) and target_url.startswith('https://') and
                     parsed.hostname and parsed.username is None and parsed.password is None and
                     not any(c.isspace() or ord(c) < 32 for c in target_url) and
                     '\\' not in target_url)
            parsed.port
        except (ValueError, TypeError, AttributeError):
            valid = False
        if not valid:
            raise ValueError('invalid_target_url')
        payload['target_url'] = target_url
    return payload


def post_verify_rm_status(repo, head_sha, changed_files, verdict, *, description=None,
                          target_url=None, ruleset_or_permission_change=False,
                          token_file=None, post_fn=None, dry_run=False) -> dict:
    sha, _ = _guard(repo, head_sha, changed_files, ruleset_or_permission_change)
    if not isinstance(verdict, str) or not verdict:
        raise ValueError('invalid_verdict')
    state = 'success' if verdict == 'meets-bar' else 'failure'
    payload = _status_payload(state, 'verify/rm', verdict, description, target_url)
    return _send(f'https://api.github.com/repos/{repo}/statuses/{sha}', payload,
                 token_file, post_fn, dry_run)


def post_cross_family_status(repo, head_sha, changed_files, *, code_author_family,
                             test_author_family=None, reviewer_family, verdict,
                             description=None, target_url=None,
                             ruleset_or_permission_change=False, token_file=None,
                             post_fn=None, dry_run=False) -> dict:
    sha, files = _guard(repo, head_sha, changed_files, ruleset_or_permission_change)
    code_fam = normalize_family(code_author_family)
    rev_fam = normalize_family(reviewer_family)
    test_fam = normalize_family(test_author_family) if test_author_family is not None else None
    for path in files:
        parts = path.split('/')
        name = parts[-1]
        is_test = name.endswith('.py') and (
            name == 'conftest.py' or 'tests' in parts[:-1] or name.startswith('test_') or name.endswith('_test.py'))
        if is_test and test_author_family is None:
            raise ValueError('test_author_family_required')
    if rev_fam in (code_fam, test_fam):
        raise PermissionError('same_family_review_forbidden')
    if not isinstance(verdict, str) or verdict not in ('APPROVE', 'REQUEST_CHANGES', 'REJECT'):
        raise ValueError('invalid_review_verdict')
    state = 'success' if verdict == 'APPROVE' else 'failure'
    payload = _status_payload(state, 'review/cross-family', verdict, description, target_url)
    return _send(f'https://api.github.com/repos/{repo}/statuses/{sha}', payload,
                 token_file, post_fn, dry_run)


def enable_pr_auto_merge(repo, pr_node_id, head_sha, changed_files, *,
                         ruleset_or_permission_change=False, token_file=None,
                         graphql_fn=None, dry_run=False) -> dict:
    sha, _ = _guard(repo, head_sha, changed_files, ruleset_or_permission_change)
    if not isinstance(pr_node_id, str) or not pr_node_id.strip():
        raise ValueError('invalid_pr_node_id')
    query = ('mutation($pullRequestId: ID!, $mergeMethod: PullRequestMergeMethod!, '
             '$expectedHeadOid: GitObjectID!) { enablePullRequestAutoMerge(input: {'
             'pullRequestId: $pullRequestId, mergeMethod: $mergeMethod, '
             'expectedHeadOid: $expectedHeadOid}) { pullRequest { id } } }')
    payload = {'query': query, 'variables': {'pullRequestId': pr_node_id,
               'mergeMethod': 'SQUASH', 'expectedHeadOid': sha}}
    return _send('https://api.github.com/graphql', payload, token_file,
                 graphql_fn, dry_run, graphql=True)


def build_ci_required_ruleset_patch(repo, existing_ruleset, *, status_integration_id=None) -> dict:
    _validate_repo(repo)
    if repo.split('/')[1].lower() == 'sov-qa':
        raise PermissionError('auto_merge_excluded: excluded_repo_sov_qa')
    if not isinstance(existing_ruleset, dict) or existing_ruleset.get('name') != 'ci-required':
        raise ValueError('invalid_ruleset')
    patch = {k: copy.deepcopy(v) for k, v in existing_ruleset.items()
             if k in ('name', 'target', 'enforcement', 'bypass_actors', 'conditions', 'rules')}
    rules = patch.setdefault('rules', [])
    status_rules = [r for r in rules if r.get('type') == 'required_status_checks']
    if not status_rules:
        status_rules = [{'type': 'required_status_checks', 'parameters': {
            'strict_required_status_checks_policy': True, 'required_status_checks': []}}]
        rules.extend(status_rules)
    for context in ('review/cross-family', 'verify/rm'):
        found = False
        for rule in status_rules:
            checks = rule.setdefault('parameters', {}).setdefault('required_status_checks', [])
            kept = []
            for check in checks:
                if check.get('context') == context:
                    if found:
                        continue
                    found = True
                    check.pop('integration_id', None)
                    if status_integration_id is not None:
                        check['integration_id'] = status_integration_id
                kept.append(check)
            checks[:] = kept
        if not found:
            check = {'context': context}
            if status_integration_id is not None:
                check['integration_id'] = status_integration_id
            status_rules[0]['parameters']['required_status_checks'].append(check)
    return patch


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError('invalid_arguments')


def main(argv=None) -> int:
    parser = _Parser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    for command in ('check-eligible', 'post-verify-rm', 'post-cross-family',
                    'enable-auto-merge', 'ruleset-patch'):
        p = sub.add_parser(command)
        p.add_argument('--repo', required=True)
        if command == 'ruleset-patch':
            p.add_argument('--existing-ruleset', required=True, help='Existing ruleset as JSON')
            p.add_argument('--status-integration-id', type=int)
            continue
        p.add_argument('--changed-file', dest='changed_files', action='append', default=[])
        p.add_argument('--ruleset-or-permission-change', action='store_true')
        if command == 'check-eligible':
            continue
        p.add_argument('--head-sha', required=True)
        p.add_argument('--token-file')
        p.add_argument('--dry-run', action='store_true')
        if command == 'enable-auto-merge':
            p.add_argument('--pr-node-id', required=True)
            continue
        p.add_argument('--verdict', required=True)
        p.add_argument('--description')
        p.add_argument('--target-url')
        if command == 'post-cross-family':
            p.add_argument('--code-author-family', required=True)
            p.add_argument('--test-author-family')
            p.add_argument('--reviewer-family', required=True)
    try:
        options = vars(parser.parse_args(argv))
        command = options.pop('command')
        if command == 'ruleset-patch':
            options['existing_ruleset'] = json.loads(options['existing_ruleset'])
        operation = {'check-eligible': check_auto_merge_eligible,
                     'post-verify-rm': post_verify_rm_status,
                     'post-cross-family': post_cross_family_status,
                     'enable-auto-merge': enable_pr_auto_merge,
                     'ruleset-patch': build_ci_required_ruleset_patch}[command]
        print(json.dumps(operation(**options)))
        return 0
    except Exception:
        print(json.dumps({'error': 'auto_merge_gate_failed'}))
        return 1


if __name__ == '__main__':
    sys.exit(main())
