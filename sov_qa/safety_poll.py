"""Persistent safety-net polling with explicit missed-webhook evidence.

State access requires a single writer; atomic replacement prevents partial
files, but does not provide cross-process transaction locking. Dispatch is
at-least-once across process crashes. Callbacks should be idempotent for the
(repo, pr, head_sha) identity. A dispatch record can request another attempt
by setting redispatch_requested to true. Completed review checks still win.
"""
from __future__ import annotations

from contextlib import nullcontext
from datetime import datetime, timezone
import inspect
import json
import math
import os
from pathlib import Path
import tempfile
import time

from .auto_merge_orchestrator import validate_sha40
from .pr_picker import AUTO_LABEL, _positive_id, _target, fetch_open_prs_with_etag, pick_review_candidates
from .read_token import DEFAULT_MIRROR_ROOT, _base, _scrub, _token, scoped_read_token, scoped_review_token
from .run_job import assert_allowed_target

_MAX_EVENTS = 1000
_MAX_STATE_BYTES = 16 * 1024 * 1024


_SAFE_ERROR_CODES = frozenset({
    "author_attestation_failed", "missing_author_call_id", "invalid_author_call_id",
    "ambiguous_author_call_id", "head_sha_mismatch", "opposite_family_required",
    "review_configuration_missing", "invalid_review_result", "forbidden_repo",
    "forbidden_protected_path", "review_check_post_failed", "read_token_failed",
    "review_token_failed", "invalid_arguments", "invalid_token", "invalid_target",
    "pr_fetch_failed", "review_failed", "review_job_failed", "safety_poll_failed",
    "review_dispatch_failed", "invalid_poll_state", "poll_state_read_failed",
    "poll_state_write_failed", "invalid_delivery_id", "invalid_timestamp",
    "invalid_pr_updated_at", "invalid_poll_arguments", "dry_run_not_supported",
    "ci_not_green", "ci_pending",
})
_SAFE_STEPS = frozenset({
    "validate_args", "load_tokens", "load_state", "fetch_open_prs",
    "pick_candidates", "review_dispatch", "save_state", "fetch_pr_snapshot",
    "check_allowed_files", "extract_author_call_id", "author_attestation",
    "run_review", "post_review_check", "ci_check", "unknown",
})
_ERROR_CODE_ALIASES = {
    "author_call_id_missing": "missing_author_call_id",
    "review_snapshot_failed": "pr_fetch_failed",
    "review_head_drift": "head_sha_mismatch",
    "author_attestation_missing": "author_attestation_failed",
    "protected_path_requires_human": "forbidden_protected_path",
    "review_failed_or_identity_invalid": "review_failed",
    "invalid_dry_run": "invalid_arguments",
}


def _safe_error_code(value, default="safety_poll_failed"):
    raw = getattr(value, "code", None)
    if not isinstance(raw, str) or not raw:
        raw = value if isinstance(value, str) else (str(value) if isinstance(value, BaseException) else "")
    raw = _ERROR_CODE_ALIASES.get(raw.strip(), raw.strip())
    return raw if raw in _SAFE_ERROR_CODES else default


def _safe_step(value, fallback="unknown"):
    raw = value if isinstance(value, str) else getattr(value, "step", None)
    if isinstance(raw, str) and raw in _SAFE_STEPS:
        return raw
    if isinstance(fallback, str) and fallback in _SAFE_STEPS:
        return fallback
    return "unknown"


def _resolve_error_code(exc, step=None):
    code = _safe_error_code(exc, default="")
    if code:
        return code
    class_name = type(exc).__name__ if isinstance(exc, BaseException) else ""
    if "ReadToken" in class_name:
        return "read_token_failed"
    if "ReviewToken" in class_name:
        return "review_token_failed"
    effective_step = _safe_step(exc, step if isinstance(step, str) else "unknown")
    return {"validate_args": "invalid_arguments", "load_tokens": "read_token_failed", "load_state": "poll_state_read_failed", "fetch_open_prs": "pr_fetch_failed", "pick_candidates": "pr_fetch_failed", "review_dispatch": "review_dispatch_failed", "save_state": "poll_state_write_failed", "extract_author_call_id": "missing_author_call_id", "author_attestation": "author_attestation_failed", "run_review": "review_failed", "post_review_check": "review_check_post_failed", "fetch_pr_snapshot": "pr_fetch_failed", "check_allowed_files": "forbidden_protected_path"}.get(effective_step, "safety_poll_failed")


class SafetyPollError(RuntimeError):
    """A fixed, non-secret polling failure."""

    def __init__(self, code, *, step=None):
        self.code = code
        self.step = step
        super().__init__(code)


def _empty_state():
    return {"etags": {}, "webhook_seen": {}, "dispatched": {}, "missed_events": []}


def _validate_state(state):
    if not isinstance(state, dict):
        raise SafetyPollError("invalid_poll_state")
    if any(not isinstance(state.get(key), dict) for key in ("etags", "webhook_seen", "dispatched")):
        raise SafetyPollError("invalid_poll_state")
    if not isinstance(state.get("missed_events"), list):
        raise SafetyPollError("invalid_poll_state")
    if any(not isinstance(event, dict) for event in state["missed_events"]):
        raise SafetyPollError("invalid_poll_state")
    if any(not isinstance(record, dict) for key in ("webhook_seen", "dispatched") for record in state[key].values()):
        raise SafetyPollError("invalid_poll_state")
    return state


def load_poll_state(state_path: Path) -> dict:
    try:
        with Path(state_path).open("rb") as stream:
            data = stream.read(_MAX_STATE_BYTES + 1)
        if len(data) > _MAX_STATE_BYTES:
            raise ValueError
        return _validate_state(json.loads(data))
    except FileNotFoundError:
        return _empty_state()
    except Exception:
        raise SafetyPollError("poll_state_read_failed", step="load_state") from None


def save_poll_state(state_path: Path, state: dict):
    temporary = None
    try:
        _validate_state(state)
        data = json.dumps(state, sort_keys=True, allow_nan=False).encode("utf-8")
        if len(data) > _MAX_STATE_BYTES:
            raise ValueError
        path = Path(state_path)
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".poll-", delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        temporary = None
    except Exception:
        raise SafetyPollError("poll_state_write_failed", step="save_state") from None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _key(repo, pr, head_sha):
    assert_allowed_target(repo)
    _positive_id(pr)
    validate_sha40(head_sha)
    return f"{repo}:{pr}:{head_sha}"


def _timestamp(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise SafetyPollError("invalid_timestamp")
    return float(value)


def record_webhook_seen(state_path: Path, repo: str, pr: int, head_sha: str, *, delivery_id: str | None = None, seen_at: float | None = None) -> dict:
    key = _key(repo, pr, head_sha)
    if delivery_id is not None and (not isinstance(delivery_id, str) or not delivery_id.strip()):
        raise SafetyPollError("invalid_delivery_id")
    state = load_poll_state(state_path)
    state["webhook_seen"][key] = {"repo": repo, "pr": pr, "head_sha": head_sha,
        "delivery_id": delivery_id, "seen_at": _timestamp(time.time() if seen_at is None else seen_at)}
    state["etags"].pop(repo, None)
    save_poll_state(state_path, state)
    return state


def _past_grace(candidate, now, grace_s):
    if grace_s <= 0:
        return True
    try:
        updated = datetime.fromisoformat(candidate["updated_at"].replace("Z", "+00:00"))
        if updated.tzinfo is None:
            raise ValueError
        return now - updated.astimezone(timezone.utc).timestamp() >= grace_s
    except Exception:
        raise SafetyPollError("invalid_pr_updated_at") from None


def run_safety_poll_sweep(owner: str, repos: list[str], *, state_path: Path, review_dispatch_fn, missed_issue_fn=None, missed_log_path: Path | None = None, read_token_cmd=None, github_token: str | None = None, dry_run: bool = False, required_label: str | None = AUTO_LABEL, opener=None, api_base="https://api.github.com", allowed_hosts=None, grace_s: float = 30.0, now_fn=None, timeout_s: float = 30.0) -> dict:
    step = "validate_args"
    if not isinstance(repos, list) or not callable(review_dispatch_fn):
        raise SafetyPollError("invalid_poll_arguments", step=step)
    if not isinstance(dry_run, bool):
        raise SafetyPollError("invalid_poll_arguments", step=step)
    if missed_issue_fn is not None and not callable(missed_issue_fn):
        raise SafetyPollError("invalid_poll_arguments", step=step)
    if github_token is not None:
        try:
            _token(github_token)
        except Exception:
            raise SafetyPollError("invalid_poll_arguments") from None
    for repo in repos:
        _target(owner, repo)
    _base(api_base, allowed_hosts)
    grace_s = _timestamp(grace_s)
    now = _timestamp((now_fn or time.time)())
    step = "load_state"
    state = load_poll_state(state_path)
    step = "load_tokens"
    summary = {"ok": True, "dry_run": dry_run, "repos_checked": 0, "not_modified": 0,
               "candidates_found": 0, "dispatched": [], "missed_events": []}
    token_context = nullcontext(github_token) if github_token is not None else scoped_read_token(cmd=read_token_cmd, opener=opener, api_base=api_base, allowed_hosts=allowed_hosts, timeout_s=timeout_s)
    with token_context as token:
        active_exc = False
        try:
            for repo in dict.fromkeys(repos):
                summary["repos_checked"] += 1
                saved_etag = state["etags"].get(repo)
                if any(
                    isinstance(entry, dict)
                    and entry.get("repo") == repo
                    and entry.get("redispatch_requested")
                    for entry in state["dispatched"].values()
                ):
                    saved_etag = None
                state["etags"].pop(repo, None)
                step = "fetch_open_prs"
                response = fetch_open_prs_with_etag(owner, repo, github_token=token,
                    etag=saved_etag, opener=opener, api_base=api_base,
                    allowed_hosts=allowed_hosts, timeout_s=timeout_s)
                if response["not_modified"]:
                    summary["not_modified"] += 1
                    if response["etag"] is not None:
                        state["etags"][repo] = response["etag"]
                    continue
                step = "pick_candidates"
                candidates = pick_review_candidates(owner, repo, response["prs"],
                    github_token=token, opener=opener, api_base=api_base,
                    allowed_hosts=allowed_hosts, timeout_s=timeout_s, required_label=required_label)
                summary["candidates_found"] += len(candidates)
                retry = False
                for candidate in candidates:
                    key = _key(repo, candidate["pr"], candidate["head_sha"])
                    dispatch = state["dispatched"].get(key, {})
                    webhook_seen = key in state["webhook_seen"]
                    if not webhook_seen:
                        if _past_grace(candidate, now, grace_s):
                            event = next((event for event in reversed(state["missed_events"])
                                if event.get("owner") == owner and event.get("repo") == repo
                                and event.get("pr") == candidate["pr"]
                                and event.get("head_sha") == candidate["head_sha"]), None)
                            if event is None and not dispatch.get("missed_recorded"):
                                event = {"kind": "missed_webhook_event", "owner": owner,
                                         "repo": repo, "pr": candidate["pr"],
                                         "head_sha": candidate["head_sha"], "detected_at": now}
                                state["missed_events"].append(event)
                                state["missed_events"] = state["missed_events"][-_MAX_EVENTS:]
                                summary["missed_events"].append(dict(event))
                                dispatch["missed_recorded"] = True
                                state["dispatched"][key] = dispatch
                                if not dry_run:
                                    save_poll_state(state_path, _scrub(state, token))
                            if event is not None:
                                if not dry_run and missed_log_path is not None and not dispatch.get("missed_logged"):
                                    with Path(missed_log_path).open("a", encoding="utf-8") as stream:
                                        stream.write(json.dumps(event, allow_nan=False) + "\n")
                                        stream.flush()
                                        os.fsync(stream.fileno())
                                    dispatch["missed_logged"] = True
                                if not dry_run and missed_issue_fn is not None and not dispatch.get("missed_alerted"):
                                    missed_issue_fn(dict(event))
                                    dispatch["missed_alerted"] = True
                        else:
                            retry = True
                    if dispatch.get("ok") is True and not dispatch.get("redispatch_requested"):
                        state["dispatched"][key] = dispatch
                        continue
                    step = "review_dispatch"
                    try:
                        if dry_run:
                            accepts_dry = False
                            try:
                                params = inspect.signature(review_dispatch_fn).parameters
                                accepts_dry = "dry_run" in params or any(param.kind == inspect.Parameter.VAR_KEYWORD for param in params.values())
                            except (ValueError, TypeError):
                                accepts_dry = False
                            if not accepts_dry:
                                raise SafetyPollError("dry_run_not_supported")
                            result = review_dispatch_fn(dict(candidate), read_token=token, dry_run=True)
                        else:
                            result = review_dispatch_fn(dict(candidate), read_token=token)
                        is_ci_pending = (
                            isinstance(result, dict)
                            and result.get("ok") is True
                            and (
                                result.get("reason") == "ci_pending"
                                or (result.get("action") == "wait" and result.get("verdict") == "PENDING")
                            )
                        )
                        is_posted_ci_rework = (
                            isinstance(result, dict)
                            and result.get("verdict") == "REWORK"
                            and (result.get("error_code") == "ci_not_green" or result.get("error") == "ci_not_green")
                            and (
                                (dry_run and isinstance(result.get("would_post_check_run"), dict))
                                or (not dry_run and bool(result.get("check_runs") or result.get("check_run")))
                            )
                        )
                        outcome = {"repo": repo, "pr": candidate["pr"],
                                   "head_sha": candidate["head_sha"], "dispatched_at": now}
                        if is_ci_pending:
                            successful = True
                            retry = True
                            outcome.update(ok=True, action="wait", reason="ci_pending",
                                           code="ci_pending", verdict="PENDING", redispatch_requested=True)
                        elif is_posted_ci_rework:
                            successful = True
                            outcome.update(ok=True, redispatch_requested=False, verdict="REWORK",
                                           code="ci_not_green", error_code="ci_not_green", step="ci_check")
                        else:
                            successful = result is not False and not (isinstance(result, dict) and result.get("ok") is False)
                            if dry_run and (not isinstance(result, dict) or not isinstance(result.get("would_post_check_run"), dict) or result.get("ok") is False):
                                successful = False
                            outcome.update(ok=successful, redispatch_requested=not successful)
                            if isinstance(result, dict) and result.get("ok") is False and (result.get("error_code") is not None or result.get("error") is not None or result.get("step") is not None):
                                outcome["error"] = _safe_error_code(result.get("error_code") or result.get("error"), "review_dispatch_failed")
                                outcome["error_code"] = outcome["error"]
                                outcome["step"] = _safe_step(result.get("step"), "review_dispatch")
                        if dry_run:
                            outcome["dry_run"] = True
                            if isinstance(result, dict):
                                outcome["would_post_check_run"] = result.get("would_post_check_run")
                    except SafetyPollError:
                        raise
                    except Exception as exc:
                        _dispatch_code = _resolve_error_code(exc, "review_dispatch")
                        _dispatch_step = _safe_step(exc, "review_dispatch")
                        dispatch.update({"ok": False, "redispatch_requested": True,
                                         "error": _dispatch_code, "error_code": _dispatch_code, "step": _dispatch_step, "dispatched_at": now})
                        state["dispatched"][key] = dispatch
                        raise SafetyPollError(_dispatch_code, step=_dispatch_step) from None
                    for _k in ("error", "error_code", "step", "action", "reason", "code", "verdict"):
                        dispatch.pop(_k, None)
                    dispatch.update(outcome)
                    state["dispatched"][key] = dispatch
                    summary["dispatched"].append(outcome)
                    retry = retry or not successful
                    summary["ok"] = summary["ok"] and successful
                    if not successful and "error_code" not in summary:
                        _first_code = outcome.get("error_code") or outcome.get("error") or "review_dispatch_failed"
                        _first_step = outcome.get("step") or "review_dispatch"
                        summary["error"] = _first_code
                        summary["error_code"] = _first_code
                        summary["step"] = _first_step
                    if not dry_run:
                        save_poll_state(state_path, _scrub(state, token))
                if not candidates and not retry and response["etag"] is not None:
                    state["etags"][repo] = response["etag"]
        except Exception as exc:
            active_exc = True
            raise SafetyPollError(_resolve_error_code(exc, step), step=_safe_step(exc, step)) from None
        except BaseException:
            active_exc = True
            raise
        finally:
            if not dry_run:
                _save_error = None
                try:
                    save_poll_state(state_path, _scrub(state, token))
                except Exception as _save_exc:
                    _save_error = _save_exc
                if _save_error is not None and not active_exc:
                    raise SafetyPollError("poll_state_write_failed", step="save_state") from None
        summary = _scrub(summary, token)
    return summary


def main(argv=None):
    from .review_job import _Parser, run_review_job_for_pr

    parser = _Parser(description="Run one safety-net sweep; use a systemd timer for scheduling")
    parser.add_argument("--owner", required=True)
    parser.add_argument("--repo", action="append", required=True, dest="repos")
    parser.add_argument("--state-path", required=True, type=Path)
    parser.add_argument("--missed-log-path", type=Path)
    parser.add_argument("--grace-s", type=float, default=30.0)
    parser.add_argument("--read-token-cmd", default="review-token")
    parser.add_argument("--review-app-token-file", type=Path, default=None)
    parser.add_argument("--review-token-cmd", default="default")
    parser.add_argument("--sov-agent-token-file", required=True, type=Path)
    parser.add_argument("--api-base", default="https://api.github.com")
    parser.add_argument("--mirror-root", default=DEFAULT_MIRROR_ROOT)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--agent-url", default=None)
    parser.add_argument("--required-label", default="sovworks-auto")
    args = parser.parse_args(argv)
    step = "validate_args"
    try:
        for repo in args.repos:
            _target(args.owner, repo)
        _base(args.api_base)
        review_cmd = None
        if args.review_token_cmd != "default":
            review_cmd = json.loads(args.review_token_cmd)
            if not isinstance(review_cmd, list):
                raise ValueError("invalid_arguments")
        step = "load_tokens"
        agent_token = _token(args.sov_agent_token_file.read_text(encoding="ascii").strip())
        def _sweep(review_token):
            def dispatch(candidate, *, read_token, dry_run=False):
                return run_review_job_for_pr(candidate["owner"], candidate["repo"], candidate["pr"],
                    read_token=read_token, dry_run=dry_run, review_app_token=review_token, sov_agent_token=agent_token,
                    expected_head_sha=candidate["head_sha"], api_base=args.api_base,
                    mirror_root=args.mirror_root, agent_url=args.agent_url, require_author_binding=True,
                    seen_calls_path=args.state_path.parent / "author-call-bindings.json")
            if args.read_token_cmd == "review-token":
                sweep_token = review_token
                sweep_cmd = None
            elif args.read_token_cmd == "default":
                sweep_token = None
                sweep_cmd = None
            else:
                sweep_token = None
                sweep_cmd = json.loads(args.read_token_cmd)
            return run_safety_poll_sweep(args.owner, args.repos, state_path=args.state_path,
                review_dispatch_fn=dispatch, missed_log_path=args.missed_log_path,
                read_token_cmd=sweep_cmd, github_token=sweep_token, dry_run=args.dry_run, required_label=args.required_label, api_base=args.api_base, grace_s=args.grace_s)
        if args.review_app_token_file is None:
            with scoped_review_token(cmd=review_cmd, api_base=args.api_base) as review_token:
                result = _sweep(review_token)
        else:
            try:
                review_token = _token(args.review_app_token_file.read_text(encoding="ascii").strip())
            except (OSError, ValueError):
                raise SafetyPollError("review_token_failed", step="load_tokens") from None
            result = _sweep(review_token)
        if isinstance(result, dict) and result.get("ok") is False:
            _dispatched = result.get("dispatched") if isinstance(result.get("dispatched"), list) else []
            _first_failed = next((entry for entry in _dispatched if isinstance(entry, dict) and entry.get("ok") is False), {})
            _main_code = result.get("error_code") or result.get("error") or _first_failed.get("error_code") or _first_failed.get("error") or "review_dispatch_failed"
            _main_step = result.get("step") or _first_failed.get("step") or "review_dispatch"
            result = {**result, "error": _main_code, "error_code": _main_code, "step": _main_step}
        print(json.dumps(_scrub(result, review_token, agent_token), allow_nan=False))
        return 0 if result["ok"] else 1
    except Exception as exc:
        safe_code = _resolve_error_code(exc, step)
        safe_step = _safe_step(exc, step)
        print(json.dumps({"ok": False, "error": safe_code, "error_code": safe_code, "step": safe_step}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
