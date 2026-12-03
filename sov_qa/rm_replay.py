"""Replay review-pack cases without exposing expected answers to reviewers.

Invoke with: python3 -W error -m sov_qa.rm_replay ...
No credentials are read and no requests are sent at import time.
"""

from __future__ import annotations

import argparse
import inspect
import json
import math
import os
import stat
from pathlib import Path

from .review_pack_validator import (
    VERDICTS,
    _pack_errors,
    load_review_pack,
    valid_rule_ids,
    validate_verdict,
)
from .rm_skill_runner import ReviewSkillError, review_with_skill


def score_case_result(case: dict, verdict: dict, pack: dict) -> dict:
    errors = validate_verdict(verdict, pack)
    expected_verdict = None
    required_rules: list[str] = []
    case_id = None
    try:
        if type(case) is not dict:
            raise ValueError
        case_id = case.get("id")
        expected = case["expected"]
        if type(case_id) is not str or not case_id.strip() or type(expected) is not dict:
            raise ValueError
        expected_verdict = expected["verdict"]
        rules = expected["blocking_rules"]
        known = valid_rule_ids(pack)
        if (
            type(expected_verdict) is not str
            or expected_verdict not in VERDICTS
            or type(rules) is not list
            or any(type(rule) is not str or rule not in known for rule in rules)
        ):
            raise ValueError
        required_rules = list(dict.fromkeys(rules))
    except (KeyError, TypeError, ValueError):
        errors.append("invalid replay case")

    actual = verdict.get("verdict") if type(verdict) is dict else None
    actual_verdict = actual if type(actual) is str else None
    findings = verdict.get("findings", []) if type(verdict) is dict else []
    present = set()
    if type(findings) is list:
        for finding in findings:
            if type(finding) is not dict or type(finding.get("rule")) is not str:
                continue
            if finding.get("blocking") is True or (
                actual_verdict == "SKIP_UNVERIFIED" and finding["rule"] == "E1"
            ):
                present.add(finding["rule"])
    missing = [rule for rule in required_rules if rule not in present]
    reviewer = verdict.get("reviewer", {}) if type(verdict) is dict else {}
    if type(reviewer) is not dict:
        reviewer = {}
    return {
        "id": case_id,
        "ok": not errors and actual_verdict == expected_verdict and not missing,
        "expected_verdict": expected_verdict,
        "actual_verdict": actual_verdict,
        "missing_rules": missing,
        "validation_errors": errors,
        "call_id": reviewer.get("call_id"),
        "reviewer_family": reviewer.get("family"),
    }


def _failure(case: dict, error: str) -> dict:
    return {
        "id": case["id"],
        "ok": False,
        "expected_verdict": case["expected"]["verdict"],
        "actual_verdict": None,
        "missing_rules": list(dict.fromkeys(case["expected"]["blocking_rules"])),
        "validation_errors": [error],
        "call_id": None,
        "reviewer_family": None,
    }


def run_replay(
    pack_dir: Path | str,
    *,
    base_url: str,
    token: str,
    api_mode: str = "v1",
    case_ids: list[str] | None = None,
    select: dict | None = None,
    author_family: str = "test-author",
    timeout_s: float = 180.0,
    opener=None,
) -> dict:
    try:
        pack = load_review_pack(pack_dir)
    except ValueError:
        raise ReviewSkillError("invalid_review_pack") from None
    if _pack_errors(pack):
        raise ReviewSkillError("invalid_review_pack")
    if type(author_family) is not str or any(
        not part.strip() for part in author_family.split(",")
    ):
        raise ReviewSkillError("invalid_author_family")

    cases = pack["cases"]
    if case_ids is not None:
        if (
            type(case_ids) is not list
            or not case_ids
            or any(type(item) is not str or not item for item in case_ids)
            or len(set(case_ids)) != len(case_ids)
        ):
            raise ReviewSkillError("invalid_case_selection")
        requested = set(case_ids)
        available = {case["id"] for case in cases}
        if requested - available:
            raise ReviewSkillError("unknown_case_id")
        cases = [case for case in cases if case["id"] in requested]
    if not cases:
        raise ReviewSkillError("empty_case_selection")

    results = []
    # Deliberately omit expected, why, and tempting_wrong_answer.
    input_keys = {
        "repo", "pr", "head_sha", "base_sha", "class", "input", "scope",
        "files", "ci", "mutation", "diff", "live_smoke",
        "full_suite", "red_on_base", "author_family",
    }
    for case in cases:
        context = {key: value for key, value in case.items() if key in input_keys}
        context.setdefault("author_family", author_family)
        if context.get("scope", "pr") == "pr" and "head_sha" in context and "base_sha" not in context:
            context["base_sha"] = "0" * 40
        try:
            extra_kwargs = {}
            try:
                parameters = inspect.signature(review_with_skill).parameters
            except (TypeError, ValueError):
                parameters = {}
            if "require_top_tier" in parameters or any(
                parameter.kind is inspect.Parameter.VAR_KEYWORD
                for parameter in parameters.values()
            ):
                extra_kwargs["require_top_tier"] = False
            verdict = review_with_skill(
                context,
                pack_dir=pack_dir,
                base_url=base_url,
                token=token,
                select=select,
                timeout_s=timeout_s,
                api_mode=api_mode,
                opener=opener,
                require_files=False,
                allow_prose_rework_evidence=True,
                **extra_kwargs,
            )
            results.append(score_case_result(case, verdict, pack))
        except ReviewSkillError as exc:
            # The runner's error strings are fixed, sanitized codes.
            code = str(exc)
            safe_codes = {
                "invalid_review_pack", "invalid_context", "invalid_class",
                "invalid_class_order", "invalid_path", "empty_file_list",
                "class_understates_files", "invalid_author_family",
                "invalid_url", "invalid_timeout", "invalid_poll_interval",
                "invalid_token", "invalid_prompt", "invalid_api_mode",
                "invalid_exclude_families",
                "invalid_selection", "invalid_opener", "review_timeout",
                "http_refused", "redirect_refused", "invalid_service_response",
                "service_request_failed", "invalid_call_id", "call_id_mismatch",
                "invalid_reviewer_family", "reviewer_family_changed",
                "missing_reviewer_family", "excluded_reviewer_family",
                "invalid_answer", "call_not_done", "invalid_verdict_json",
                "invalid_reviewer", "invalid_verdict", "review_target_mismatch",
                "review_evidence_mismatch", "reviewer_model_below_top_tier",
                "reviewer_tier_below_top", "missing_reviewer_model_attestation",
                "rework_shopping_blocked", "conflicting_reviewer_model_attestation",
                "invalid_reviewer_model_attestation", "invalid_review_attempt_log",
                "invalid_review_attempt_record", "invalid_require_top_tier",
            }
            results.append(_failure(
                case, code if code in safe_codes else "review_failed"
            ))
    passed = sum(result["ok"] is True for result in results)
    return {
        "ok": bool(results) and passed == len(results),
        "passed": passed,
        "total": len(results),
        "cases": results,
    }


def _read_token_file(path: str) -> str:
    """Require an existing, non-symlink regular file with mode exactly 0400.

    Never chmod, create, follow a final symlink, or fall back to environment
    variables. Refuse platforms unable to provide the required open semantics.
    """
    if type(path) is not str or not path:
        raise ReviewSkillError("invalid_token_file")
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_NONBLOCK"):
        raise ReviewSkillError("secure_token_open_unavailable")
    fd = None
    try:
        before = os.lstat(path)
        if not stat.S_ISREG(before.st_mode) or stat.S_IMODE(before.st_mode) != 0o400:
            raise ReviewSkillError("invalid_token_file")
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        flags |= getattr(os, "O_CLOEXEC", 0)
        fd = os.open(path, flags)
        opened = os.fstat(fd)
        if (
            not stat.S_ISREG(opened.st_mode)
            or stat.S_IMODE(opened.st_mode) != 0o400
            or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino)
            or opened.st_size < 1
            or opened.st_size > 16384
        ):
            raise ReviewSkillError("invalid_token_file")
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, min(4096, 16385 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > 16384:
                raise ReviewSkillError("invalid_token_file")
        after = os.fstat(fd)
        if (
            stat.S_IMODE(after.st_mode) != 0o400
            or after.st_size != opened.st_size
            or after.st_mtime_ns != opened.st_mtime_ns
            or after.st_ctime_ns != opened.st_ctime_ns
            or total != opened.st_size
        ):
            raise ReviewSkillError("token_file_changed")
        token = b"".join(chunks).decode("ascii")
        # Permit exactly one conventional terminating newline.
        if token.endswith("\r\n"):
            token = token[:-2]
        elif token.endswith("\n"):
            token = token[:-1]
        if not token or any(ord(char) < 33 or ord(char) > 126 for char in token):
            raise ReviewSkillError("invalid_token_file")
        return token
    except ReviewSkillError:
        raise
    except (OSError, UnicodeError, ValueError):
        raise ReviewSkillError("token_file_refused") from None
    finally:
        if fd is not None:
            os.close(fd)


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse normally echoes invalid argument values.
        raise ReviewSkillError("invalid_arguments")


def main(argv=None) -> int:
    parser = _Parser(description="Replay the RM reviewer review-pack cases.")
    parser.add_argument("--pack-dir", required=True)
    parser.add_argument("--url", required=True)
    parser.add_argument("--token-file", required=True)
    parser.add_argument("--case", action="append", dest="case_ids")
    parser.add_argument("--client")
    parser.add_argument("--service")
    parser.add_argument("--model")
    parser.add_argument("--timeout-s", type=float, default=180.0)
    parser.add_argument("--api-mode", choices=("v1", "gen4"), default="v1")
    try:
        args = parser.parse_args(argv)
        if not math.isfinite(args.timeout_s) or args.timeout_s <= 0:
            raise ReviewSkillError("invalid_timeout")
        # Validate the pack and requested cases before touching the token.
        pack = load_review_pack(args.pack_dir)
        if _pack_errors(pack):
            raise ReviewSkillError("invalid_review_pack")
        if args.case_ids is not None:
            available = {case["id"] for case in pack["cases"]}
            if (
                len(set(args.case_ids)) != len(args.case_ids)
                or any(case_id not in available for case_id in args.case_ids)
            ):
                raise ReviewSkillError("invalid_case_selection")
        select = {
            key: value
            for key, value in {
                "client": args.client,
                "service": args.service,
                "model": args.model,
            }.items()
            if value is not None
        } or None
        token = _read_token_file(args.token_file)
        try:
            scorecard = run_replay(
                args.pack_dir,
                base_url=args.url,
                token=token,
                case_ids=args.case_ids,
                select=select,
                api_mode=args.api_mode,
                timeout_s=args.timeout_s,
            )
        finally:
            token = ""
    except (ReviewSkillError, ValueError, OSError):
        scorecard = {
            "ok": False,
            "passed": 0,
            "total": 0,
            "cases": [],
            "error": "replay_refused",
        }
    except KeyboardInterrupt:
        scorecard = {
            "ok": False,
            "passed": 0,
            "total": 0,
            "cases": [],
            "error": "replay_interrupted",
        }
    except Exception:
        # No traceback may expose request objects or sensitive local values.
        scorecard = {
            "ok": False,
            "passed": 0,
            "total": 0,
            "cases": [],
            "error": "replay_failed",
        }
    print(json.dumps(scorecard, ensure_ascii=True, allow_nan=False, sort_keys=True))
    return 0 if scorecard["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
