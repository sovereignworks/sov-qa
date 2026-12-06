"""Reconcile reviewed pull requests through the configured merge job."""

from __future__ import annotations

import argparse
import fcntl
import json
import math
import os
import re
import shlex
import tempfile
from collections.abc import Sequence
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from .auto_merge_orchestrator import validate_sha40
from .merge_job import (
    _broker_fetcher,
    _load_json,
    fetch_broker_attestation,
    fetch_broker_author_attestation,
    run_merge_job,
)
from .pr_picker import (
    AUTO_LABEL,
    REVIEW_APP_ID,
    REVIEW_CHECK_NAME,
    _positive_id,
    _target,
    fetch_open_prs_with_etag,
    is_valid_etag,
    pick_merge_candidates,
)
from .read_token import _base, _request, _scrub, _token, scoped_read_token
from .review_job import _validate_agent_url
from .run_job import assert_allowed_target

__all__ = [
    "DEFAULT_HOLD_PATH",
    "KNOWN_BLOCKED_REASONS",
    "MergeWatcherError",
    "extract_approvals_from_check_runs",
    "load_watcher_state",
    "reconcile_merge_queue",
    "save_watcher_state",
    "main",
]

DEFAULT_HOLD_PATH = Path("/etc/sovworks-pipeline/HOLD")
KNOWN_BLOCKED_REASONS = frozenset({
    "ci_not_green", "ci_pending", "ci_failed", "no_check_runs",
    "checks_pending", "checks_failed", "required_check_missing_or_not_success",
    "missing_required_check", "head_sha_mismatch", "pr_not_open",
    "pr_draft_or_unknown", "pr_mergeability_unconfirmed",
    "protected_path_requires_approval", "repo_not_allowed",
    "insufficient_approvals", "insufficient_distinct_families",
    "merge_helper_refused", "no_changed_files",
    "required_label_missing", "conflicting_check_run_id",
    "pipeline_held", "check_suites_truncated",
})
_STATE_LIMIT = 16 * 1024 * 1024
_REVIEW_FIELDS = {"verdict", "reviewer_family", "reviewer_call_id", "author_family"}


class MergeWatcherError(RuntimeError):
    def __init__(self, code: str, *, step: str | None = None):
        self.code = code
        self.step = step
        super().__init__(code)


def _review_fields(check, head_sha):
    output = check.get("output")
    if not isinstance(output, dict):
        return None
    report = output.get("summary") or output.get("text")
    if not isinstance(report, str):
        return None
    lines = report.splitlines()
    if not lines or lines[0] != f"head_sha: {head_sha}":
        return None
    fields = {"head_sha": head_sha}
    for line in lines[1:]:
        if not line.strip():
            break
        name, separator, value = line.partition(":")
        if separator:
            name, value = name.strip(), value.strip()
            if name in fields or (name in _REVIEW_FIELDS and not value):
                return None
            fields[name] = value
    return fields if _REVIEW_FIELDS <= fields.keys() else None


def extract_approvals_from_check_runs(
    check_runs: Sequence[dict],
    *,
    head_sha: str,
    check_name: str = REVIEW_CHECK_NAME,
    review_app_id: int = REVIEW_APP_ID,
) -> list[dict]:
    validate_sha40(head_sha)
    latest = {}
    for check in check_runs:
        if not isinstance(check, dict) or check.get("name") != check_name:
            continue
        app = check.get("app")
        if (
            not isinstance(app, dict)
            or type(app.get("id")) is not int
            or app["id"] != review_app_id
            or check.get("head_sha") != head_sha
            or check.get("status") != "completed"
        ):
            continue
        fields = _review_fields(check, head_sha)
        if fields is None:
            continue
        family = fields["reviewer_family"].casefold()
        started_at, check_id = check.get("started_at"), check.get("id")
        rank = (
            started_at if isinstance(started_at, str) else "",
            check_id if type(check_id) is int else 0,
        )
        if family not in latest or rank > latest[family][0]:
            latest[family] = (rank, check.get("conclusion"), fields)

    entries = []
    for family, (_, conclusion, fields) in latest.items():
        author = fields["author_family"].casefold()
        call_id = fields["reviewer_call_id"]
        if (
            conclusion == "success"
            and fields["verdict"] == "APPROVE"
            and "unavailable" not in (family, author)
            and family != author
            and re.fullmatch(r"[0-9a-fA-F]{32}", call_id)
        ):
            entries.append({
                "call_id": call_id, "verdict": "APPROVE", "head_sha": head_sha,
                "family": family, "author_family": author,
            })
    if len({entry["author_family"] for entry in entries}) > 1:
        return []
    return sorted(entries, key=lambda entry: (entry["family"], entry["call_id"]))


def _empty_state():
    return {"etags": {}, "processed": {}, "escalations": {}}


def _validate_state(state):
    if not isinstance(state, dict):
        raise ValueError("invalid watcher state")
    if "etag_verified_empty" in state:
        verified_empty = state["etag_verified_empty"]
        if not isinstance(verified_empty, dict) or any(
            not isinstance(key, str) for key in verified_empty
        ):
            raise ValueError("invalid etag_verified_empty")
        if any(not is_valid_etag(entry) for entry in verified_empty.values()):
            raise ValueError("invalid ETag")
    for section in _empty_state():
        entries = state.get(section)
        if not isinstance(entries, dict):
            raise ValueError("invalid watcher state section")
        for key, entry in entries.items():
            if not isinstance(key, str):
                raise ValueError("invalid watcher state key")
            if section == "etags":
                if not is_valid_etag(entry):
                    raise ValueError("invalid ETag")
                continue
            if not isinstance(entry, dict):
                raise ValueError("invalid watcher state entry")
            attempts = entry.get("attempts", 0)
            if type(attempts) is not int or attempts < 0:
                raise ValueError("invalid attempt count")
            if section == "processed" and entry.get("status") not in (
                "merged", "blocked", "escalated"
            ):
                raise ValueError("invalid processed status")


def _reject_json_constant(value):
    raise ValueError(f"invalid JSON constant {value}")


def load_watcher_state(state_path: Path) -> dict:
    try:
        with Path(state_path).open("rb") as stream:
            data = stream.read(_STATE_LIMIT + 1)
        if len(data) > _STATE_LIMIT:
            raise ValueError("watcher state exceeds size limit")
        state = json.loads(data, parse_constant=_reject_json_constant)
        if isinstance(state, dict) and isinstance(state.get("etags"), dict):
            verified_empty = state.get("etag_verified_empty")
            for repo, entry in list(state["etags"].items()):
                if (
                    isinstance(repo, str)
                    and isinstance(entry, str)
                    and not is_valid_etag(entry)
                    and not (isinstance(verified_empty, dict) and repo in verified_empty)
                ):
                    state["etags"].pop(repo, None)
        _validate_state(state)
        return state
    except FileNotFoundError:
        return _empty_state()
    except (OSError, ValueError, TypeError, RecursionError) as exc:
        raise MergeWatcherError("watcher_state_read_failed", step="load_state") from exc


def save_watcher_state(state_path: Path, state: dict) -> None:
    tmp = None
    try:
        path = Path(state_path)
        _validate_state(state)
        data = json.dumps(state, sort_keys=True, allow_nan=False).encode("utf-8")
        if len(data) > _STATE_LIMIT:
            raise ValueError("watcher state exceeds size limit")
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            dir=path.parent, prefix=".merge-watcher-", delete=False
        ) as stream:
            tmp = stream.name
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
        tmp = None
    except (OSError, ValueError, TypeError, RecursionError) as exc:
        raise MergeWatcherError("watcher_state_write_failed", step="save_state") from exc
    finally:
        if tmp is not None:
            try:
                os.unlink(tmp)
            except OSError:
                pass


@contextmanager
def _state_lock(path, dry_run):
    if dry_run:
        yield
        return
    parent = Path(path).resolve().parent
    fd = None
    try:
        try:
            parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
            fcntl.flock(fd, fcntl.LOCK_EX)
        except OSError as exc:
            raise MergeWatcherError("watcher_state_lock_failed", step="load_state") from exc
        yield
    finally:
        if fd is not None:
            os.close(fd)


def _held(hold_path, summary):
    if hold_path is None:
        return None
    try:
        Path(hold_path).lstat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise MergeWatcherError("hold_check_failed", step="hold") from exc
    return {**summary, "held": True, "hold_path": str(hold_path)}


def _check_runs(owner, repo, head_sha, *, base, token, opener, timeout_s):
    validate_sha40(head_sha)
    endpoint = f"{base}/repos/{owner}/{repo}/commits/{head_sha}/check-runs"
    origin = urlsplit(endpoint)
    url = f"{endpoint}?filter=all&per_page=100"
    checks, seen = [], set()
    for _ in range(30):
        if url in seen:
            break
        seen.add(url)
        status, headers, data = _request(
            "GET", url, token, opener=opener, timeout_s=timeout_s
        )
        if status != 200 or not isinstance(data, dict):
            break
        page = data.get("check_runs")
        if not isinstance(page, list):
            break
        checks.extend(page)
        link = headers.get("Link") or headers.get("link") or ""
        next_page = re.search(r'<([^>]+)>\s*;\s*rel\s*=\s*"next"', link)
        if next_page is None:
            return checks
        url = urljoin(url, next_page[1])
        target = urlsplit(url)
        if (target.scheme, target.netloc, target.path) != (
            origin.scheme, origin.netloc, origin.path
        ) or target.fragment:
            break
    raise MergeWatcherError("check_runs_fetch_failed", step="fetch_check_runs")


def _candidate_result(candidate, *, owner, repo, base, job_args, lookup, job_fn):
    try:
        checks = _check_runs(
            owner, repo, candidate["head_sha"], base=base,
            token=job_args["github_token"], opener=job_args["opener"],
            timeout_s=job_args["timeout_s"],
        )
        approvals = extract_approvals_from_check_runs(
            checks, head_sha=candidate["head_sha"]
        )
    except Exception:
        return {"blocked_reason": "check_runs_fetch_failed"}
    try:
        human_approval = (
            lookup(f"{owner}/{repo}", candidate["pr"], candidate["head_sha"])
            if lookup is not None else None
        )
    except Exception:
        return {"blocked_reason": "approval_lookup_failed"}
    try:
        return job_fn(
            owner=owner,
            repo=repo,
            pr=candidate["pr"],
            head_sha=candidate["head_sha"],
            approvals=approvals,
            human_approval=human_approval,
            **{key: value for key, value in job_args.items() if key != "timeout_s"},
        )
    except Exception:
        return {"blocked_reason": "merge_job_exception"}


def _record_result(result, candidate, key, state, summary, now_iso, max_attempts, triage):
    dry_run = summary["dry_run"]
    res = result if isinstance(result, dict) else {}
    prev = state["processed"].get(key, {})
    attempts = prev.get("attempts", 0) + 1
    record = {"attempts": attempts, "updated_at": now_iso}
    if res.get("merge_sha") is not None:
        record["merge_sha"] = res["merge_sha"]
    if res.get("merged") is True and not dry_run:
        summary["merged"].append({
            **candidate, "merge_sha": res.get("merge_sha"),
            "matched_rule": res.get("matched_rule"),
        })
        state["processed"][key] = {
            **record, "status": "merged", "merge_sha": res.get("merge_sha")
        }
        return
    reason = res.get("blocked_reason")
    if dry_run and isinstance(result, dict) and not reason:
        summary["would_merge"].append({
            **candidate, "merge_command": res.get("merge_command"),
            "matched_rule": res.get("matched_rule"),
        })
        return
    if not isinstance(reason, str) or not reason:
        reason = "unknown_merge_failure"
    unseen = reason not in KNOWN_BLOCKED_REASONS
    should_escalate = unseen or attempts >= max_attempts
    failure = {"blocked_reason": reason, "attempts": attempts, "unseen": unseen}
    summary["blocked"].append({**candidate, **failure, "escalated": should_escalate})
    if not dry_run:
        state["processed"][key] = {
            **record, "status": "escalated" if should_escalate else "blocked",
            "blocked_reason": reason,
        }
    esc_key = f"{key}:{reason}"
    if should_escalate and esc_key not in state["escalations"]:
        case = {**candidate, **failure}
        triage_out = None
        if not dry_run and triage is not None:
            try:
                triage_out = triage(dict(case))
            except Exception:
                triage_out = {"ok": False, "error": "triage_failed"}
        summary["escalated"].append({**case, "triage": triage_out})
        if not dry_run:
            state["escalations"][esc_key] = {**failure, "escalated_at": now_iso}


def _has_blocked(state, repo):
    return any(
        key.startswith(f"{repo}#")
        and entry["status"] in ("blocked", "escalated")
        and entry.get("blocked_reason") != "merge_revoke_failed"
        for key, entry in state["processed"].items()
    )


def reconcile_merge_queue(
    owner: str, repos: Sequence[str], *, state_path: Path, policy: dict,
    github_token: str, broker_fetch_fn, author_broker_fetch_fn=None,
    approval_lookup_fn=None, triage_fn=None,
    merge_job_fn=None, merge_runner=None, merge_cmd_prefix: Sequence[str] | None = None,
    required_label: str | None = AUTO_LABEL, required_checks: list[str] | None = None,
    hold_path: Path | None = None, max_attempts_before_escalate: int = 3, opener=None,
    api_base: str = "https://api.github.com", allowed_hosts=None, timeout_s: float = 30.0,
    dry_run: bool = False, now: datetime | None = None,
) -> dict:
    summary = {
        "ok": True, "held": False, "dry_run": dry_run, "repos_checked": 0,
        "not_modified": 0, "candidates_found": 0, "merged": [], "would_merge": [],
        "blocked": [], "escalated": [],
    }
    held = _held(hold_path, summary)
    if held is not None:
        return held
    try:
        if (
            not isinstance(repos, (list, tuple)) or not repos
            or not all(isinstance(repo, str) for repo in repos)
            or not isinstance(policy, dict) or not isinstance(dry_run, bool)
            or type(max_attempts_before_escalate) is not int
            or max_attempts_before_escalate < 1 or isinstance(timeout_s, bool)
            or not math.isfinite(timeout_s) or timeout_s <= 0
        ):
            raise ValueError("invalid watcher arguments")
    except Exception as exc:
        raise MergeWatcherError("invalid_arguments", step="validate_args") from exc
    for repo in repos:
        try:
            assert_allowed_target(repo)
        except Exception as exc:
            if str(exc) == "forbidden_repo" or getattr(exc, "code", None) == "forbidden_repo":
                raise MergeWatcherError("forbidden_repo", step="validate_args") from exc
            raise MergeWatcherError("invalid_arguments", step="validate_args") from exc
    try:
        for repo in repos:
            _target(owner, repo)
        _token(github_token)
        base = _base(api_base, allowed_hosts=allowed_hosts)
    except Exception as exc:
        raise MergeWatcherError("invalid_arguments", step="validate_args") from exc

    http = dict(
        github_token=github_token, opener=opener, api_base=api_base,
        allowed_hosts=allowed_hosts, timeout_s=timeout_s,
    )
    job_args = dict(
        **http, policy=policy, broker_fetch_fn=broker_fetch_fn,
        author_broker_fetch_fn=author_broker_fetch_fn, required_checks=required_checks,
        required_labels=(required_label,) if isinstance(required_label, str) and required_label.strip() else None,
        dry_run=dry_run, now=now, merge_runner=merge_runner, merge_cmd_prefix=merge_cmd_prefix,
        hold_path=hold_path,
    )
    job_fn = run_merge_job if merge_job_fn is None else merge_job_fn
    now_iso = (now if now is not None else datetime.now(timezone.utc)).isoformat()
    with _state_lock(state_path, dry_run):
        held = _held(hold_path, summary)
        if held is not None:
            return held
        state = load_watcher_state(state_path)
        for repo in repos:
            summary["repos_checked"] += 1
            etag = None
            cached_etag = state["etags"].get(repo)
            verified_empty = state.get("etag_verified_empty")
            if (
                is_valid_etag(cached_etag)
                and not _has_blocked(state, repo)
                and isinstance(verified_empty, dict)
                and verified_empty.get(repo) == cached_etag
            ):
                etag = cached_etag
            response = fetch_open_prs_with_etag(owner, repo, etag=etag, **http)
            if response["not_modified"]:
                if not etag:
                    raise MergeWatcherError("unexpected_not_modified", step="fetch_open_prs")
                summary["not_modified"] += 1
                continue
            candidates = pick_merge_candidates(
                owner, repo, response["prs"], required_label=required_label, **http
            )
            summary["candidates_found"] += len(candidates)
            for candidate in candidates:
                pr = _positive_id(candidate["pr"])
                head_sha = candidate["head_sha"]
                key = f"{repo}#{pr}@{head_sha}"
                prev = state["processed"].get(key, {})
                if prev.get("status") == "merged" or prev.get("blocked_reason") == "merge_revoke_failed":
                    continue
                fields = {"pr": pr, "head_sha": head_sha}
                held = _held(hold_path, summary)
                if held is not None:
                    return held
                result = _candidate_result(
                    fields, owner=owner, repo=repo, base=base, job_args=job_args,
                    lookup=approval_lookup_fn, job_fn=job_fn,
                )

                def triage(case):
                    return triage_fn({**case, "repo": f"{owner}/{repo}"})

                count = len(summary["escalated"])
                _record_result(
                    result, {"repo": repo, **fields}, key, state, summary, now_iso,
                    max_attempts_before_escalate, triage if triage_fn is not None else None,
                )
                if len(summary["escalated"]) != count:
                    summary["escalated"][-1]["repo"] = f"{owner}/{repo}"
                if not dry_run:
                    save_watcher_state(state_path, _scrub(state, github_token))
            if not dry_run:
                if (
                    is_valid_etag(response["etag"])
                    and not response["prs"]
                    and not _has_blocked(state, repo)
                ):
                    state["etags"][repo] = response["etag"]
                    state.setdefault("etag_verified_empty", {})[repo] = response["etag"]
                else:
                    state["etags"].pop(repo, None)
                    if isinstance(state.get("etag_verified_empty"), dict):
                        state["etag_verified_empty"].pop(repo, None)
        if not dry_run:
            save_watcher_state(state_path, _scrub(state, github_token))
    return _scrub(summary, github_token)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--owner", required=True)
    parser.add_argument("--repo", action="append", required=True)
    parser.add_argument("--state-path", type=Path, required=True)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--broker-url", default=os.environ.get("SOV_AGENT_V1_URL") or "http://127.0.0.1:18790")
    parser.add_argument("--sov-agent-token-file", type=Path, required=True)
    parser.add_argument("--read-token-cmd", default="default")
    parser.add_argument("--required-label", default=AUTO_LABEL)
    parser.add_argument("--no-required-label", action="store_true")
    parser.add_argument("--required-check", action="append")
    parser.add_argument("--hold-path", type=Path, default=DEFAULT_HOLD_PATH)
    parser.add_argument("--max-attempts", type=int, default=3)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    try:
        options = dict(
            state_path=args.state_path, hold_path=args.hold_path, dry_run=args.dry_run,
            required_label=None if args.no_required_label else args.required_label,
            required_checks=args.required_check, max_attempts_before_escalate=args.max_attempts,
        )
        if _held(args.hold_path, {}) is not None:
            result = reconcile_merge_queue(
                args.owner, args.repo, policy={}, github_token="", broker_fetch_fn=None, **options
            )
        else:
            policy = _load_json(args.policy)
            agent_token = _token(args.sov_agent_token_file.read_text(encoding="utf-8").strip())
            if urlsplit(args.broker_url).scheme == "http":
                _validate_agent_url(args.broker_url)

                def broker_fetch(call_id):
                    try:
                        return fetch_broker_attestation(
                            args.broker_url, call_id, agent_token, opener=None, timeout_s=30.0
                        )
                    except Exception:
                        raise MergeWatcherError("broker_fetch_failed", step="broker_fetch") from None

                def author_fetch(call_id):
                    try:
                        return fetch_broker_author_attestation(
                            args.broker_url, call_id, agent_token, opener=None, timeout_s=30.0
                        )
                    except Exception:
                        raise MergeWatcherError("broker_fetch_failed", step="broker_fetch") from None
            else:
                from .merge_job import _broker_author_fetcher

                broker_fetch = _broker_fetcher(args.broker_url, agent_token)
                raw_author_fetch = _broker_author_fetcher(args.broker_url, agent_token)

                def author_fetch(call_id):
                    try:
                        return raw_author_fetch(call_id)
                    except Exception:
                        raise MergeWatcherError("broker_fetch_failed", step="broker_fetch") from None

            read_cmd = None
            if args.read_token_cmd not in (None, "default"):
                try:
                    read_cmd = shlex.split(args.read_token_cmd)
                except ValueError:
                    raise MergeWatcherError("invalid_arguments", step="read_token") from None
                if not read_cmd:
                    raise MergeWatcherError("invalid_arguments", step="read_token")
            with scoped_read_token(cmd=read_cmd) as github_token:
                result = reconcile_merge_queue(
                    args.owner, args.repo, policy=policy, github_token=github_token,
                    broker_fetch_fn=broker_fetch, author_broker_fetch_fn=author_fetch,
                    **options,
                )
                result = _scrub(_scrub(result, github_token), agent_token)
    except MergeWatcherError as exc:
        result = {"ok": False, "error": exc.code, "step": exc.step}
    except Exception:
        result = {"ok": False, "error": "merge_watcher_failed"}
    print(json.dumps(result, sort_keys=True))
    return 0 if result.get("ok") is True else 1


if __name__ == "__main__":
    raise SystemExit(main())
