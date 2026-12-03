"""GitHub auto-merge handoff after exact-SHA review check."""
from __future__ import annotations
import inspect
import json
import re
import subprocess
import urllib.error
import urllib.parse
import urllib.request

__all__ = ['AutoMergeHandoffError', 'REVIEW_APP_ID', 'REVIEW_CHECK_NAME', 'verify_review_check_passed', 'enable_github_auto_merge', 'assert_allowed_target', 'assert_allowed_files', 'validate_sha40']

_SHA40_RE = re.compile(r'[0-9a-f]{40}')
_FORBIDDEN = frozenset({'gateway-checks', 'sov-qa'})
_PROTECTED = frozenset({'.github', '.sov-qa', 'governance_pack', 'review_pack'})
_DEFAULT_HOSTS = frozenset({'api.github.com'})
REVIEW_APP_ID = 6029924
REVIEW_CHECK_NAME = 'review/cross-family'

class AutoMergeHandoffError(RuntimeError):
    pass

def assert_allowed_target(repo):
    if isinstance(repo, str) and repo.strip().lower() in _FORBIDDEN:
        raise AutoMergeHandoffError('forbidden_repo')
    if not isinstance(repo, str) or re.fullmatch(r'[a-z0-9-]+', repo) is None or repo in {'.', '..'}:
        raise AutoMergeHandoffError('invalid_repo')
    return repo

def assert_allowed_files(files):
    if not isinstance(files, list) or not files:
        raise AutoMergeHandoffError('forbidden_protected_path')
    for name in files:
        if not isinstance(name, str) or not name:
            raise AutoMergeHandoffError('forbidden_protected_path')
        normalized = name.replace(chr(92), '/')
        parts = normalized.split('/')
        if any(part.strip().casefold() in _PROTECTED for part in parts):
            raise AutoMergeHandoffError('forbidden_protected_path')
        if normalized.startswith('/') or any(ord(ch) < 32 or ord(ch) == 127 for ch in name) or any(part in {'', '.', '..'} or part != part.strip() for part in parts) or ':' in normalized:
            raise AutoMergeHandoffError('forbidden_protected_path')

def validate_sha40(sha):
    if not isinstance(sha, str) or _SHA40_RE.fullmatch(sha) is None:
        raise AutoMergeHandoffError('invalid_sha')
    return sha

def _validate_owner(owner):
    if not isinstance(owner, str) or re.fullmatch(r'[A-Za-z0-9_.-]+', owner) is None or owner in {'.', '..'}:
        raise AutoMergeHandoffError('invalid_owner')
    return owner

def _validate_token(token):
    if not isinstance(token, str) or not token or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in token):
        raise AutoMergeHandoffError('invalid_token')
    return token

def _validate_review_identity(review_app_id, check_name):
    if isinstance(review_app_id, bool) or review_app_id != REVIEW_APP_ID or check_name != REVIEW_CHECK_NAME:
        raise AutoMergeHandoffError('invalid_review_identity')

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, 'redirect_refused', headers, fp)

def _build_opener():
    return urllib.request.build_opener(_NoRedirect())

def _validate_api_base(api_base, allowed_hosts):
    if allowed_hosts is None:
        hosts = set(_DEFAULT_HOSTS)
    elif isinstance(allowed_hosts, str):
        hosts = {allowed_hosts.strip().casefold()} if allowed_hosts.strip() else set()
    else:
        hosts = {str(h).strip().casefold() for h in allowed_hosts if isinstance(h, str) and h.strip()}
    if not isinstance(api_base, str) or not api_base or api_base.strip() != api_base or '?' in api_base or '#' in api_base:
        raise AutoMergeHandoffError('invalid_api_base')
    parsed = urllib.parse.urlparse(api_base)
    if parsed.scheme != 'https' or not parsed.hostname or parsed.hostname.casefold() not in hosts:
        raise AutoMergeHandoffError('invalid_api_base')
    return api_base.rstrip('/')

def _fetch_json(url, token, opener):
    headers = {'Accept': 'application/vnd.github+json', 'Authorization': 'Bearer ' + token, 'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'sovworks-webhook'}
    req = urllib.request.Request(url, headers=headers, method='GET')
    opener_obj = opener if opener is not None else _build_opener()
    try:
        if hasattr(opener_obj, 'open'):
            resp = opener_obj.open(req, timeout=30)
        elif callable(opener_obj):
            try:
                resp = opener_obj(req)
            except TypeError:
                resp = opener_obj(url)
        else:
            raise AutoMergeHandoffError('review_check_not_green')
        if isinstance(resp, dict):
            return resp
        if isinstance(resp, (bytes, bytearray)):
            return json.loads(bytes(resp).decode('utf-8'))
        if isinstance(resp, str):
            return json.loads(resp)
        data = resp.read() if hasattr(resp, 'read') else None
        if hasattr(resp, 'close'):
            try:
                resp.close()
            except Exception:
                pass
        if isinstance(data, (bytes, bytearray)):
            data = bytes(data).decode('utf-8')
        return json.loads(data) if data else {}
    except AutoMergeHandoffError:
        raise AutoMergeHandoffError('review_check_not_green') from None
    except Exception:
        raise AutoMergeHandoffError('review_check_not_green') from None

def verify_review_check_passed(owner, repo, head_sha, *, github_token, review_app_id=REVIEW_APP_ID, check_name=REVIEW_CHECK_NAME, opener=None, api_base='https://api.github.com', allowed_hosts=None):
    _validate_review_identity(review_app_id, check_name)
    _validate_owner(owner)
    assert_allowed_target(repo)
    validate_sha40(head_sha)
    _validate_token(github_token)
    base = _validate_api_base(api_base, allowed_hosts)
    url = base + '/repos/' + urllib.parse.quote(owner, safe='') + '/' + urllib.parse.quote(repo, safe='') + '/commits/' + urllib.parse.quote(head_sha, safe='') + '/check-runs'
    payload = _fetch_json(url, github_token, opener)
    runs = []
    if isinstance(payload, dict):
        runs = payload.get('check_runs') or []
    elif isinstance(payload, list):
        runs = payload
    if not isinstance(runs, list):
        raise AutoMergeHandoffError('review_check_not_green')
    for run in runs:
        if not isinstance(run, dict):
            continue
        app = run.get('app') if isinstance(run.get('app'), dict) else {}
        if run.get('name') == check_name and app.get('id') == review_app_id and run.get('head_sha') == head_sha and run.get('status') == 'completed' and run.get('conclusion') == 'success':
            check_id = run.get('id')
            return {'ok': True, 'id': check_id, 'review_check_id': check_id, 'check_run_id': check_id, 'name': check_name, 'app_id': review_app_id, 'head_sha': head_sha, 'status': 'completed', 'conclusion': 'success', 'owner': owner, 'repo': repo}
    raise AutoMergeHandoffError('review_check_not_green')

def _call_merge_fn(merge_fn, owner, repo, pr, head_sha, merge_method):
    values = {'owner': owner, 'repo': repo, 'pr': pr, 'head_sha': head_sha, 'merge_method': merge_method, 'method': merge_method}
    try:
        sig = inspect.signature(merge_fn)
    except (ValueError, TypeError):
        raise AutoMergeHandoffError("auto_merge_failed") from None
    params = list(sig.parameters.values())
    has_var = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in params)
    names = [p.name for p in params if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY)]
    if has_var or not names:
        args = (owner, repo, pr, head_sha, merge_method)
        kwargs = {}
    else:
        candidate = {name: values[name] for name in names if name in values}
        if len(candidate) == len(names) and candidate:
            args = ()
            kwargs = candidate
        else:
            args = (owner, repo, pr, head_sha, merge_method)
            kwargs = {}
    try:
        sig.bind(*args, **kwargs)
    except TypeError:
        raise AutoMergeHandoffError('auto_merge_failed') from None
    return merge_fn(*args, **kwargs)

def enable_github_auto_merge(owner, repo, pr, head_sha, files, *, read_token, merge_cmd=None, merge_fn=None, merge_method='SQUASH', review_app_id=REVIEW_APP_ID, check_name=REVIEW_CHECK_NAME, opener=None, api_base='https://api.github.com', allowed_hosts=None, timeout_s=60.0):
    _validate_review_identity(review_app_id, check_name)
    _validate_owner(owner)
    assert_allowed_target(repo)
    assert_allowed_files(files)
    validate_sha40(head_sha)
    _validate_token(read_token)
    if isinstance(pr, bool) or not isinstance(pr, int) or pr <= 0:
        raise AutoMergeHandoffError('invalid_pr')
    if merge_method not in {'MERGE', 'SQUASH', 'REBASE'}:
        raise AutoMergeHandoffError('invalid_merge_method')
    try:
        review = verify_review_check_passed(owner, repo, head_sha, github_token=read_token, review_app_id=review_app_id, check_name=check_name, opener=opener, api_base=api_base, allowed_hosts=allowed_hosts)
    except AutoMergeHandoffError as exc:
        code = str(exc) if str(exc) in {'review_check_not_green', 'forbidden_repo', 'forbidden_protected_path', 'invalid_review_identity'} else 'review_check_not_green'
        raise AutoMergeHandoffError(code) from None
    except Exception:
        raise AutoMergeHandoffError('review_check_not_green') from None
    review_id = review.get('review_check_id') if isinstance(review, dict) else None
    if review_id is None and isinstance(review, dict):
        review_id = review.get('id')
    if merge_fn is not None:
        try:
            result = _call_merge_fn(merge_fn, owner, repo, pr, head_sha, merge_method)
        except AutoMergeHandoffError:
            raise AutoMergeHandoffError('auto_merge_failed') from None
        except Exception:
            raise AutoMergeHandoffError('auto_merge_failed') from None
        if not isinstance(result, dict) or result.get('ok') is not True:
            raise AutoMergeHandoffError('auto_merge_failed')
    else:
        cmd = merge_cmd if merge_cmd is not None else ('sudo', '-n', '-u', 'sovworks-merge', '/usr/local/sbin/sovworks-merge', '--enable-auto-merge', '--repo', owner + '/' + repo, '--pr', str(pr), '--head-sha', head_sha, '--method', merge_method)
        try:
            proc = subprocess.run(list(cmd), shell=False, capture_output=True, text=True, timeout=float(timeout_s))
        except Exception:
            raise AutoMergeHandoffError('auto_merge_failed') from None
        if getattr(proc, 'returncode', 1) != 0:
            raise AutoMergeHandoffError('auto_merge_failed')
        out = (getattr(proc, 'stdout', '') or '').strip()
        try:
            parsed = json.loads(out) if out else None
        except Exception:
            raise AutoMergeHandoffError('auto_merge_failed') from None
        if not isinstance(parsed, dict) or parsed.get('ok') is not True:
            raise AutoMergeHandoffError('auto_merge_failed')
    return {'ok': True, 'auto_merge_enabled': True, 'owner': owner, 'repo': repo, 'pr': pr, 'head_sha': head_sha, 'merge_method': merge_method, 'review_check_id': review_id}
