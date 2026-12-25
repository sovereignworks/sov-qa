"""Fail-closed test-execution proof gate bound to exact PR head SHA.

Refuses any landing where the required CI check lacks a valid v1 proof marker,
ran on a different commit, collected zero tests, passed zero tests (all skipped),
reported failures/errors, or has inconsistent counts.
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from .http_util import validate_sha

PROOF_MARKER_RE = re.compile(r"<!--\s*sov-test-proof:\s*(\{.*?\})\s*-->", re.DOTALL)
PROOF_KEYS = frozenset({"v", "head_sha", "collected", "passed", "failed", "errors", "skipped"})
INT_KEYS = ("collected", "passed", "failed", "errors", "skipped")


def format_test_proof_marker(
    *, head_sha: str, collected: int, passed: int, failed: int, errors: int, skipped: int
) -> str:
    """Emit canonical machine-parseable test-proof comment for check-run output.summary."""
    sha = validate_sha(head_sha)
    payload = {
        "v": 1,
        "head_sha": sha,
        "collected": int(collected),
        "passed": int(passed),
        "failed": int(failed),
        "errors": int(errors),
        "skipped": int(skipped),
    }
    return f"<!-- sov-test-proof: {json.dumps(payload, separators=(',', ':'), sort_keys=True)} -->"


def parse_junit_xml_to_proof(xml_path: str | Path, *, head_sha: str) -> dict[str, Any]:
    """Build a canonical v1 test-proof dict from a pytest/unittest JUnit XML file."""
    sha = validate_sha(head_sha)
    root = ET.parse(Path(xml_path)).getroot()
    suites = [root] if root.tag == "testsuite" else list(root.findall("testsuite"))
    if not suites:
        raise ValueError("junit_missing_testsuite")
    collected = 0
    failed = 0
    errors = 0
    skipped = 0
    for suite in suites:
        collected += int(suite.attrib.get("tests", "0"))
        failed += int(suite.attrib.get("failures", "0"))
        errors += int(suite.attrib.get("errors", "0"))
        skipped += int(suite.attrib.get("skipped", "0"))
    passed = collected - failed - errors - skipped
    return {
        "v": 1,
        "head_sha": sha,
        "collected": collected,
        "passed": passed,
        "failed": failed,
        "errors": errors,
        "skipped": skipped,
    }


def _no_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate_key:{k}")
        out[k] = v
    return out


def extract_test_proof(summary: str | None) -> dict[str, Any] | None:
    """Extract a single unambiguous v1 test-proof JSON object from check-run summary text."""
    if not isinstance(summary, str) or not summary:
        return None
    matches = PROOF_MARKER_RE.findall(summary)
    if len(matches) != 1:
        return None
    try:
        obj = json.loads(matches[0], object_pairs_hook=_no_dup_keys)
    except ValueError:
        return None
    return obj if isinstance(obj, dict) else None


def _validate_proof_payload(obj: dict[str, Any], *, expected_head_sha: str) -> tuple[bool, str]:
    if set(obj.keys()) != PROOF_KEYS or obj.get("v") != 1 or type(obj.get("v")) is not int:
        return False, "test_proof_invalid_payload"
    proof_sha = obj.get("head_sha")
    if not isinstance(proof_sha, str) or proof_sha != expected_head_sha:
        return False, "test_proof_head_sha_mismatch"
    counts: dict[str, int] = {}
    for key in INT_KEYS:
        val = obj.get(key)
        if type(val) is not int or val < 0:
            return False, "test_proof_invalid_payload"
        counts[key] = val
    if counts["collected"] <= 0:
        return False, "test_proof_no_tests_collected"
    if counts["failed"] > 0 or counts["errors"] > 0:
        return False, "test_proof_failures_present"
    if counts["passed"] <= 0:
        return False, "test_proof_all_tests_skipped"
    total = counts["passed"] + counts["failed"] + counts["errors"] + counts["skipped"]
    if total != counts["collected"]:
        return False, "test_proof_count_mismatch"
    return True, "ok"


def verify_test_proof(
    check_runs: Iterable[dict[str, Any]],
    *,
    head_sha: str,
    check_name: str,
    allowed_app_ids: set[int],
) -> tuple[bool, str]:
    """Verify the latest completed check run from a pinned App carries valid exact-SHA test proof."""
    expected_sha = validate_sha(head_sha)
    if not allowed_app_ids:
        return False, "test_proof_unpinned_app_id"
    trusted = [c for c in check_runs if c.get("name") == check_name and c.get("app_id") in allowed_app_ids]
    if not trusted:
        return False, "test_proof_missing_or_untrusted"
    latest = max(trusted, key=lambda c: (int(c.get("id") or 0), str(c.get("completed_at") or "")))
    if latest.get("status") != "completed" or latest.get("conclusion") != "success":
        return False, "test_proof_check_not_success"
    output = latest.get("output")
    summary = output.get("summary") if isinstance(output, dict) else latest.get("summary")
    payload = extract_test_proof(summary if isinstance(summary, str) else None)
    if payload is None:
        return False, "test_proof_invalid_payload"
    return _validate_proof_payload(payload, expected_head_sha=expected_sha)
