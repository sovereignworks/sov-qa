"""Fail-closed exact-SHA test-proof verifier backed by GitHub Actions JUnit XML artifacts.

Never reads self-declared check-run output.summary text. Instead, binds proof directly to:
- a completed success check run from pinned GitHub Actions App ID 15368,
- the Actions workflow run matching exact PR head_sha,
- the downloaded JUnit XML artifact zip from that exact run_id (bounded size, no DTD/ENTITY),
- and an optional base-commit proof floor so deleting tests or skipping 226/227 is refused.
"""

from __future__ import annotations

import io
import json
import re
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from .http_util import validate_sha

PROOF_ARTIFACT_NAME = "sov-test-junit"
PROOF_XML_NAME = "test-results.xml"
MAX_JUNIT_ZIP_BYTES = 5 * 1024 * 1024
MAX_JUNIT_XML_BYTES = 5 * 1024 * 1024
INT_KEYS = ("collected", "passed", "failed", "errors", "skipped")
PROOF_KEYS = frozenset({"v", "head_sha", *INT_KEYS})
_RUN_ID_RE = re.compile(r"/actions/runs/(\d+)")
_XML_UNSAFE_RE = re.compile(rb"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)


class _NoAuthRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is not None:
            new_req.remove_header("Authorization")
        return new_req


def _parse_junit_bytes(raw_xml: bytes, *, head_sha: str) -> dict[str, Any]:
    sha = validate_sha(head_sha)
    if len(raw_xml) > MAX_JUNIT_XML_BYTES:
        raise ValueError("junit_xml_too_large")
    if _XML_UNSAFE_RE.search(raw_xml):
        raise ValueError("junit_xml_forbidden_dtd_or_entity")
    try:
        root = ET.fromstring(raw_xml)
    except ET.ParseError as exc:
        raise ValueError("test_proof_artifact_invalid") from exc
    suites = [root] if root.tag == "testsuite" else list(root.findall("testsuite"))
    if not suites:
        raise ValueError("test_proof_artifact_invalid")
    cases = [tc for s in suites for tc in s.findall("testcase")]
    collected = len(cases)
    failed = sum(1 for tc in cases if tc.find("failure") is not None)
    errors = sum(1 for tc in cases if tc.find("error") is not None)
    skipped = sum(
        1 for tc in cases
        if tc.find("failure") is None and tc.find("error") is None and tc.find("skipped") is not None
    )
    return {
        "v": 1,
        "head_sha": sha,
        "collected": collected,
        "passed": collected - failed - errors - skipped,
        "failed": failed,
        "errors": errors,
        "skipped": skipped,
    }


def parse_junit_xml_to_proof(xml_path: str | Path, *, head_sha: str) -> dict[str, Any]:
    """Build a canonical v1 test-proof dict from a local JUnit XML file."""
    return _parse_junit_bytes(Path(xml_path).read_bytes(), head_sha=head_sha)


def extract_junit_xml_from_zip(zip_bytes: bytes, *, head_sha: str) -> dict[str, Any]:
    """Safely extract and parse test-results.xml from a GitHub Actions artifact zip."""
    if len(zip_bytes) > MAX_JUNIT_ZIP_BYTES:
        raise ValueError("junit_zip_too_large")
    try:
        with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
            matches = [
                info for info in zf.infolist()
                if not info.is_dir() and Path(info.filename).name == PROOF_XML_NAME and ".." not in Path(info.filename).parts
            ]
            if len(matches) != 1:
                raise ValueError("junit_xml_missing_or_ambiguous")
            info = matches[0]
            if info.file_size > MAX_JUNIT_XML_BYTES:
                raise ValueError("junit_xml_too_large")
            with zf.open(info, "r") as fh:
                raw = fh.read(MAX_JUNIT_XML_BYTES + 1)
    except (zipfile.BadZipFile, RuntimeError, OSError) as exc:
        raise ValueError("test_proof_artifact_invalid") from exc
    return _parse_junit_bytes(raw, head_sha=head_sha)


def extract_run_id_from_check(check_run: dict[str, Any]) -> int | None:
    """Extract numeric GitHub Actions run_id from a check run's details_url or html_url."""
    for key in ("details_url", "html_url"):
        val = check_run.get(key)
        if isinstance(val, str) and (m := _RUN_ID_RE.search(val)):
            return int(m.group(1))
    return None


def _validate_counts(obj: dict[str, Any]) -> tuple[dict[str, int] | None, str]:
    if set(obj.keys()) != PROOF_KEYS or type(obj.get("v")) is not int or obj.get("v") != 1:
        return None, "test_proof_invalid_payload"
    counts: dict[str, int] = {}
    for key in INT_KEYS:
        val = obj.get(key)
        if type(val) is not int or val < 0:
            return None, "test_proof_invalid_payload"
        counts[key] = val
    if counts["collected"] <= 0:
        return None, "test_proof_no_tests_collected"
    if counts["failed"] > 0 or counts["errors"] > 0:
        return None, "test_proof_failures_present"
    if counts["passed"] <= 0:
        return None, "test_proof_all_tests_skipped"
    if counts["passed"] + counts["failed"] + counts["errors"] + counts["skipped"] != counts["collected"]:
        return None, "test_proof_count_mismatch"
    return counts, "ok"


def validate_test_proof(
    head_proof: dict[str, Any],
    *,
    expected_head_sha: str,
    base_proof: dict[str, Any] | None = None,
    allow_shrink: bool = False,
) -> tuple[bool, str]:
    """Validate exact-SHA proof counts and optional base-commit non-regression floor."""
    expected_sha = validate_sha(expected_head_sha)
    if head_proof.get("head_sha") != expected_sha:
        return False, "test_proof_head_sha_mismatch"
    counts, err = _validate_counts(head_proof)
    if counts is None:
        return False, err
    if base_proof is not None and not allow_shrink:
        base_counts, base_err = _validate_counts(base_proof)
        if base_counts is None:
            return False, f"test_proof_base_invalid:{base_err}"
        if counts["collected"] < base_counts["collected"]:
            return False, "test_proof_collected_dropped"
        if counts["passed"] < base_counts["passed"]:
            return False, "test_proof_passed_dropped"
    return True, "ok"


def _github_json(url: str, token: str) -> dict[str, Any]:
    req = urllib.request.Request(
        url,
        headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json", "User-Agent": "sov-qa-test-proof"},
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def fetch_junit_proof_from_github_run(
    *,
    owner: str,
    repo: str,
    run_id: int,
    expected_head_sha: str,
    token: str,
    api_base: str = "https://api.github.com",
    artifact_name: str = PROOF_ARTIFACT_NAME,
) -> dict[str, Any]:
    """Fetch and verify the JUnit XML artifact zip directly from GitHub Actions for an exact run/SHA."""
    sha = validate_sha(expected_head_sha)
    base = api_base.rstrip("/")
    run = _github_json(f"{base}/repos/{owner}/{repo}/actions/runs/{int(run_id)}", token)
    if run.get("head_sha") != sha:
        raise ValueError("test_proof_head_sha_mismatch")
    if run.get("status") != "completed" or run.get("conclusion") != "success":
        raise ValueError("test_proof_check_not_success")
    arts = _github_json(f"{base}/repos/{owner}/{repo}/actions/runs/{int(run_id)}/artifacts", token).get("artifacts") or []
    matches = [a for a in arts if a.get("name") == artifact_name and not a.get("expired")]
    if len(matches) != 1:
        raise ValueError("test_proof_artifact_missing_or_ambiguous")
    dl_url = f"{base}/repos/{owner}/{repo}/actions/artifacts/{int(matches[0]['id'])}/zip"
    opener = urllib.request.build_opener(_NoAuthRedirect)
    req = urllib.request.Request(
        dl_url,
        headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json", "User-Agent": "sov-qa-test-proof"},
    )
    with opener.open(req, timeout=30) as resp:
        zip_bytes = resp.read(MAX_JUNIT_ZIP_BYTES + 1)
    return extract_junit_xml_from_zip(zip_bytes, head_sha=sha)


def _load_checked_artifact(
    check_runs: Iterable[dict[str, Any]],
    *,
    sha: str,
    check_name: str,
    allowed_app_ids: set[int],
    artifact_proof_loader,
) -> tuple[dict[str, Any] | None, str]:
    if not allowed_app_ids:
        return None, "test_proof_unpinned_app_id"
    trusted = [c for c in check_runs if c.get("name") == check_name and c.get("app_id") in allowed_app_ids]
    if not trusted:
        return None, "test_proof_missing_or_untrusted"
    latest = max(trusted, key=lambda c: (int(c.get("id") or 0), str(c.get("completed_at") or "")))
    if latest.get("status") != "completed" or latest.get("conclusion") != "success":
        return None, "test_proof_check_not_success"
    run_id = extract_run_id_from_check(latest)
    if run_id is None:
        return None, "test_proof_missing_run_id"
    try:
        proof = artifact_proof_loader(run_id, sha)
    except ValueError as exc:
        return None, str(exc)
    except OSError:
        return None, "test_proof_artifact_fetch_failed"
    return proof, "ok"


def verify_test_proof(
    check_runs: Iterable[dict[str, Any]],
    *,
    head_sha: str,
    check_name: str,
    allowed_app_ids: set[int],
    artifact_proof_loader,
    base_proof: dict[str, Any] | None = None,
    allow_shrink: bool = False,
) -> tuple[bool, str]:
    """Verify the latest pinned Actions check run via trusted artifact loader and base floor."""
    expected_sha = validate_sha(head_sha)
    head_proof, load_err = _load_checked_artifact(
        check_runs, sha=expected_sha, check_name=check_name,
        allowed_app_ids=allowed_app_ids, artifact_proof_loader=artifact_proof_loader,
    )
    if head_proof is None:
        return False, load_err
    return validate_test_proof(head_proof, expected_head_sha=expected_sha, base_proof=base_proof, allow_shrink=allow_shrink)


def resolve_base_test_proof(
    base_check_runs: Iterable[dict[str, Any]],
    *,
    base_sha: str,
    check_name: str,
    allowed_app_ids: set[int],
    artifact_proof_loader,
    allow_missing_base: bool = False,
) -> tuple[dict[str, Any] | None, str]:
    """Fetch and validate the base commit's own test proof; fail closed unless bootstrap is explicit."""
    if not isinstance(base_sha, str) or len(base_sha) != 40:
        return (None, "base_missing_bootstrapped") if allow_missing_base else (None, "test_proof_base_missing")
    try:
        valid_base_sha = validate_sha(base_sha)
    except ValueError:
        return (None, "base_missing_bootstrapped") if allow_missing_base else (None, "test_proof_base_missing")
    base_proof, load_err = _load_checked_artifact(
        base_check_runs, sha=valid_base_sha, check_name=check_name,
        allowed_app_ids=allowed_app_ids, artifact_proof_loader=artifact_proof_loader,
    )
    if base_proof is None:
        if allow_missing_base:
            return None, "base_missing_bootstrapped"
        return None, "test_proof_base_missing" if load_err == "test_proof_missing_or_untrusted" else f"test_proof_base_invalid:{load_err}"
    ok, val_err = validate_test_proof(base_proof, expected_head_sha=valid_base_sha)
    if not ok:
        return (None, "base_missing_bootstrapped") if allow_missing_base else (None, f"test_proof_base_invalid:{val_err}")
    return base_proof, "ok"
