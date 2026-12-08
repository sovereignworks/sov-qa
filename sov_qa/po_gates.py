"""Deterministic Spec Kit, approval, oracle, and canary gates."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import stat
from collections.abc import Sequence
from datetime import datetime, timedelta, timezone
from pathlib import Path, PureWindowsPath


class PoGateError(ValueError):
    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


VALID_GATES = frozenset({"A", "B"})
VALID_AUTHORITIES = frozenset({"human_owner", "simulated_owner_sandbox"})
ARCHITECTURE_CHANGE_CLASSES = frozenset({"new_database", "new_external_service", "new_cost_class"})
SANDBOX_FORBIDDEN_ACTIONS = frozenset({
    "oracle_rebaseline",
    "scope_relaxation",
    "modify_releasability_checklist",
    "production_deploy",
})
DEFAULT_CANARY_CAPS = {
    "max_interview_rounds": 8,
    "max_elapsed_s": 7200,
    "max_tokens": 500000,
    "max_attempts_per_story": 3,
    "max_no_progress_cycles": 2,
}

_SPEC_FILES = ("constitution.md", "spec.md", "plan.md", "tasks.md")
_ORACLE_LAYERS = ("journeys", "contracts", "visuals", "config")
_REPO = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", re.ASCII)
_SHA1 = re.compile(r"[0-9a-fA-F]{40}")
_SHA256 = re.compile(r"[0-9a-fA-F]{64}")
_UTC_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}"
    r"(?:[:][0-9]{2}(?:[.,][0-9]+)?)?(?:Z|\+00:00)"
)
_EARS = re.compile(
    r"(?:(?:WHEN|WHILE|WHERE)\s+(?P<context>.+?)\s+"
    r"|IF\s+(?P<condition>.+?)\s+THEN\s+)?"
    r"THE\s+SYSTEM\s+SHALL\s+(?P<response>.+)",
    re.IGNORECASE,
)
_LIST_PREFIX = re.compile(r"^(?:[-*]|[0-9]+\.)[ \t]+")
_SHALL = re.compile(r"\bSHALL\b", re.IGNORECASE)
_TASK = re.compile(r"^-\s+(?:(?:\[[ xX]\])(?:\s+|$))?.*\S|^-\s+\[[ xX]\]$")
_SNAPSHOT_UPDATE = re.compile(
    rb"""--update-snapshots|"""
    rb"""\bupdateSnapshots\b['"`]?\s*\]?\s*[:=]"""
    rb"""(?!\s*(?:(['"`])(?:none|false)\1|(?:none|false))"""
    rb"""[^\S\r\n]*(?:[\r\n,;}\]]|\Z))""",
    re.IGNORECASE,
)


def _nonblank(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _matches(pattern: re.Pattern[str], value: object) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _member(value: object, choices: frozenset[str]) -> bool:
    return isinstance(value, str) and value in choices


def _is_sequence(value: object) -> bool:
    return isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray))


def _normalize_architecture_changes(changes: Sequence[str]) -> list[str]:
    if not _is_sequence(changes) or not all(
        _member(change, ARCHITECTURE_CHANGE_CLASSES) for change in changes
    ):
        raise PoGateError("invalid_architecture_change")
    return sorted(set(changes))


def constitution_template(project_name: str) -> str:
    if not _nonblank(project_name):
        raise PoGateError("invalid_project_name")
    heading = " ".join(project_name.splitlines()).strip()
    return f"""# {heading} Constitution

## Core non-negotiable rules

1. **No vendor lock-in.** Keep project data and workflows portable.
2. **CLI-first.** Expose supported workflows through `sov-client`.
3. **Tests-first.** Demonstrate a failing test before implementing the change,
   then make the test pass (red-then-green).
4. **EARS acceptance criteria.** Specify observable behavior using EARS,
   including `WHEN ... THE SYSTEM SHALL ...` for event-driven criteria.
5. **Living product direction.** The Product Owner sets direction through the
   product map and Spec Kit artifacts and can update them freely every sprint.
   Stage 8 emits a short "what changed" diff for routine updates and keeps
   existing gates closed.
6. **Chat sign-offs.** The Product Owner gives sign-off in chat for Gate A and
   for Gate B following Tech Lead architecture review. The system automatically
   binds the Product Owner's words to the commit SHA and SHA-256 fingerprint.
   Gate B re-triggers only for a new database, a new external service, or a new
   cost class.
7. **Mockups.** Use polished HTML5 mockups for the MVP, the next wave, and risky
   seams. Use rough wireframes for the rest. Refresh both as the team learns.
8. **Digest-bound Playwright oracles.** Lock the 3-layer oracle bundle
   (journeys, contracts, and visuals) and its configuration to a SHA-256 manifest.
   `--update-snapshots` is forbidden in CI.
9. **Independent cross-family reviews.** AI builders may change tests or oracles
   and implementation code in the same PR only with approval from an independent
   opposite-family AI reviewer (e.g., a non-Claude reviewer for Claude-authored code).
"""


def _valid_ears(value: str) -> bool:
    match = _EARS.fullmatch(value.strip())
    if match is None:
        return False
    context = match["context"] or match["condition"]
    if context is not None and not context.strip().rstrip(",").strip():
        return False
    return sum(
        any(char.isalnum() for char in word)
        for word in match["response"].split()
    ) >= 2


def validate_ears_criteria(criteria: Sequence[str]) -> dict:
    if not isinstance(criteria, (list, tuple)) or not criteria:
        return {"ok": False, "reason": "empty_criteria", "valid_count": 0, "invalid": []}

    invalid = []
    for index, criterion in enumerate(criteria):
        if not isinstance(criterion, str):
            invalid.append({
                "index": index,
                "text": repr(criterion),
                "reason": "invalid_ears_criteria",
            })
        elif not _valid_ears(criterion):
            invalid.append({
                "index": index,
                "text": criterion,
                "reason": "invalid_ears_criteria",
            })
    return {
        "ok": not invalid,
        "reason": "invalid_ears_criteria" if invalid else "valid",
        "valid_count": len(criteria) - len(invalid),
        "invalid": invalid,
    }


def validate_spec_kit_dir(spec_dir: Path | str) -> dict:
    result = {"ok": False, "reason": "missing_spec_dir", "files": [],
              "ears_count": 0, "errors": []}
    try:
        root = _resolve_directory(spec_dir)
    except PoGateError:
        return result

    contents = {}
    for name in _SPEC_FILES:
        try:
            value = _read_file(root, name).decode("utf-8")
        except (PoGateError, UnicodeError):
            value = ""
        if value.strip():
            contents[name] = value
        else:
            result["errors"].append(name)
    result["files"] = list(contents)
    if result["errors"]:
        result["reason"] = "missing_spec_file"
        return result

    candidates = []
    for line in contents["spec.md"].splitlines():
        candidate = _LIST_PREFIX.sub("", line.strip(), count=1)
        if _SHALL.search(candidate):
            candidates.append(candidate)
    ears = validate_ears_criteria(candidates)
    result["ears_count"] = ears["valid_count"]
    if not ears["ok"]:
        result["reason"] = "missing_ears_criteria"
        result["errors"] = ["spec.md"]
    elif not any(_TASK.fullmatch(line.strip()) for line in contents["tasks.md"].splitlines()):
        result["reason"] = "missing_tasks"
        result["errors"] = ["tasks.md"]
    else:
        result.update(ok=True, reason="valid")
    return result


def _resolve_directory(directory: Path | str) -> Path:
    try:
        root = Path(directory).resolve(strict=True)
        if root.is_dir():
            return root
    except (OSError, RuntimeError, TypeError, ValueError):
        pass
    raise PoGateError("invalid_repo_root")


def _clean_path(path: object) -> bool:
    if not isinstance(path, str) or not path or "\x00" in path or "\\" in path:
        return False
    if PureWindowsPath(path).drive:
        return False
    if not all(part not in {"", ".", ".."} for part in path.split("/")):
        return False
    try:
        path.encode("utf-8")
    except UnicodeError:
        return False
    return True


def _valid_path_sequence(paths: object) -> bool:
    return _is_sequence(paths) and all(_clean_path(path) for path in paths)


def _resolve_repo_path(root: Path, relative_path: str) -> Path:
    resolved = (root / relative_path).resolve()
    if not resolved.is_relative_to(root):
        raise PoGateError("path_escapes_root")
    return resolved


def _read_file(root: Path, relative_path: str) -> bytes:
    if not _clean_path(relative_path):
        raise PoGateError("invalid_manifest_path")
    try:
        resolved = _resolve_repo_path(root, relative_path)
        if not stat.S_ISREG(resolved.stat().st_mode):
            raise PoGateError("missing_manifest_file")
        return resolved.read_bytes()
    except (OSError, RuntimeError) as exc:
        raise PoGateError("missing_manifest_file") from exc


def _manifest_digest(files: list[dict]) -> str:
    encoded = json.dumps(files, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _collect_manifest(
    root: Path, paths: Sequence[str], *, scan_paths: frozenset[str] = frozenset()
) -> dict:
    files = []
    for path in sorted(set(paths)):
        data = _read_file(root, path)
        if path in scan_paths and _SNAPSHOT_UPDATE.search(data):
            raise PoGateError("snapshot_update_forbidden_in_ci")
        files.append({"path": path, "sha256": hashlib.sha256(data).hexdigest()})
    return {"manifest_sha256": _manifest_digest(files), "files": files}


def compute_manifest(repo_root: Path | str, rel_paths: Sequence[str]) -> dict:
    root = _resolve_directory(repo_root)
    if not isinstance(rel_paths, (list, tuple)):
        raise PoGateError("invalid_manifest_path")
    if not rel_paths:
        raise PoGateError("empty_manifest_paths")
    if not all(_clean_path(path) for path in rel_paths):
        raise PoGateError("invalid_manifest_path")
    return _collect_manifest(root, rel_paths)


def _manifest_entries(manifest: object) -> dict[str, str] | None:
    if not isinstance(manifest, dict) or not _matches(_SHA256, manifest.get("manifest_sha256")):
        return None
    files = manifest.get("files")
    if not isinstance(files, list) or not files:
        return None

    entries = {}
    for entry in files:
        if not isinstance(entry, dict) or entry.keys() != {"path", "sha256"}:
            return None
        path, digest = entry["path"], entry["sha256"]
        if not _clean_path(path) or not _matches(_SHA256, digest) or path in entries:
            return None
        entries[path] = digest
    return entries


def verify_manifest(repo_root: Path | str, expected_manifest: dict) -> dict:
    result = {
        "ok": False,
        "reason": "invalid_manifest",
        "gate_reopened": True,
        "expected_sha256": None,
        "actual_sha256": None,
        "drifted_paths": [],
        "missing_paths": [],
    }
    entries = _manifest_entries(expected_manifest)
    if entries is None:
        return result

    expected_sha = expected_manifest["manifest_sha256"]
    result["expected_sha256"] = expected_sha

    try:
        root = _resolve_directory(repo_root)
    except PoGateError:
        result.update(reason="manifest_drifted", missing_paths=sorted(entries))
        return result

    actual_files = []
    path_escapes_root = False
    for path, expected_file_sha in sorted(entries.items()):
        try:
            data = _read_file(root, path)
        except PoGateError as exc:
            if exc.code == "path_escapes_root":
                path_escapes_root = True
                result["drifted_paths"].append(path)
            else:
                result["missing_paths"].append(path)
            continue

        actual_file_sha = hashlib.sha256(data).hexdigest()
        actual_files.append({"path": path, "sha256": actual_file_sha})
        if actual_file_sha != expected_file_sha.lower():
            result["drifted_paths"].append(path)

    if len(actual_files) == len(entries):
        result["actual_sha256"] = _manifest_digest(actual_files)
    if path_escapes_root:
        result["reason"] = "path_escapes_root"
    elif result["actual_sha256"] == expected_sha.lower() and not result["drifted_paths"]:
        result.update(ok=True, reason="manifest_valid", gate_reopened=False)
    else:
        result["reason"] = "manifest_drifted"
    return result


def _manifest_changes(manifest: dict) -> dict:
    return {
        "changed_paths": sorted(manifest["drifted_paths"]),
        "missing_paths": sorted(manifest["missing_paths"]),
    }


def _utc_now(now: datetime | None) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    if now.utcoffset() is None:
        return now.replace(tzinfo=timezone.utc)
    return now.astimezone(timezone.utc)


def _parse_utc_timestamp(value: object, error_code: str) -> datetime:
    if not _matches(_UTC_TIMESTAMP, value):
        raise PoGateError(error_code)
    try:
        timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise PoGateError(error_code) from exc
    if timestamp.utcoffset() != timedelta(0):
        raise PoGateError(error_code)
    return timestamp


def _check_expiry(expires_at: object, now: datetime) -> None:
    if expires_at is None:
        return
    expiry = _parse_utc_timestamp(expires_at, "invalid_expires_at")
    if expiry <= now:
        raise PoGateError("approval_expired")


def _check_approval_fields(
    gate: object, repo: object, head_sha: object, actor: object,
    quote: object, authority: object,
) -> None:
    if not _member(gate, VALID_GATES):
        raise PoGateError("invalid_gate")
    if not _matches(_REPO, repo):
        raise PoGateError("invalid_repo")
    if not _matches(_SHA1, head_sha):
        raise PoGateError("invalid_head_sha")
    if not _nonblank(actor):
        raise PoGateError("invalid_actor")
    if not _nonblank(quote):
        raise PoGateError("invalid_quote")
    if not _member(authority, VALID_AUTHORITIES):
        raise PoGateError("invalid_authority")


def _check_simulated_owner(authority: str, sandbox: bool, action: object) -> None:
    if authority == "simulated_owner_sandbox":
        if sandbox is not True:
            raise PoGateError("sandbox_required_for_simulated_owner")
        if not _nonblank(action) or _member(action, SANDBOX_FORBIDDEN_ACTIONS):
            raise PoGateError("simulated_owner_action_forbidden")


def build_gate_approval(
    *,
    gate: str,
    repo: str,
    head_sha: str,
    repo_root: Path | str,
    rel_paths: Sequence[str],
    actor: str,
    quote: str,
    authority: str = "human_owner",
    sandbox: bool = False,
    action: str = "gate_approve",
    expires_at: str | None = None,
    now: datetime | None = None,
) -> dict:
    _check_approval_fields(gate, repo, head_sha, actor, quote, authority)
    _check_simulated_owner(authority, sandbox, action)
    if not isinstance(sandbox, bool):
        raise PoGateError("invalid_sandbox")
    if not _nonblank(action):
        raise PoGateError("invalid_action")
    approved_at = _utc_now(now)
    _check_expiry(expires_at, approved_at)
    manifest = compute_manifest(repo_root, rel_paths)
    return {
        "gate": gate,
        "repo": repo,
        "head_sha": head_sha,
        "actor": actor.strip(),
        "quote": quote.strip(),
        "authority": authority,
        "sandbox": sandbox,
        "action": action,
        "approved_at": approved_at.isoformat(),
        "expires_at": expires_at,
        **manifest,
    }


def _manifest_consistent(expected_manifest: dict) -> bool:
    entries = _manifest_entries(expected_manifest)
    if entries is None:
        return False

    expected_sha = expected_manifest["manifest_sha256"].lower()
    canonical_files = [
        {"path": path, "sha256": digest.lower()} for path, digest in sorted(entries.items())
    ]
    return (
        _manifest_digest(expected_manifest["files"]) == expected_sha
        and _manifest_digest(canonical_files) == expected_sha
    )


def verify_gate_approval(
    approval: dict,
    *,
    expected_gate: str,
    expected_repo: str,
    expected_head_sha: str,
    repo_root: Path | str,
    sandbox: bool = False,
    action: str = "gate_approve",
    now: datetime | None = None,
    architecture_changes: Sequence[str] = (),
) -> dict:
    result = {
        "ok": False,
        "reason": "invalid_approval",
        "gate_reopened": False,
        "reapproval_required": False,
        "drifted_paths": [],
    }
    if not isinstance(approval, dict):
        return result
    try:
        gate, repo, head_sha = (approval.get(key) for key in ("gate", "repo", "head_sha"))
        authority = approval.get("authority")
        _check_approval_fields(
            gate, repo, head_sha, approval.get("actor"), approval.get("quote"), authority
        )
        if gate != expected_gate:
            raise PoGateError("gate_mismatch")
        if repo != expected_repo:
            raise PoGateError("repo_mismatch")
        if head_sha != expected_head_sha:
            raise PoGateError("head_sha_mismatch")

        approved_sandbox = approval.get("sandbox")
        approved_action = approval.get("action")
        _check_simulated_owner(authority, sandbox is True and approved_sandbox is True, action)
        _check_simulated_owner(authority, approved_sandbox, approved_action)
        if not isinstance(sandbox, bool) or not isinstance(approved_sandbox, bool):
            raise PoGateError("invalid_sandbox")
        if not _nonblank(action) or not _nonblank(approved_action):
            raise PoGateError("invalid_action")
        approved_at = approval.get("approved_at")
        if not _matches(_UTC_TIMESTAMP, approved_at):
            raise PoGateError("invalid_approved_at")
        try:
            approved_dt = datetime.fromisoformat(approved_at.replace("Z", "+00:00"))
        except ValueError as exc:
            raise PoGateError("invalid_approved_at") from exc
        current_now = _utc_now(now)
        if approved_dt.utcoffset() != timedelta(0) or approved_dt > current_now:
            raise PoGateError("invalid_approved_at")
        expires_at = approval.get("expires_at")
        if expires_at is not None:
            expires_dt = _parse_utc_timestamp(expires_at, "invalid_expires_at")
            if approved_dt >= expires_dt:
                raise PoGateError("invalid_approved_at")
            if expires_dt <= current_now:
                raise PoGateError("approval_expired")
        changes = _normalize_architecture_changes(architecture_changes)
    except PoGateError as exc:
        result["reason"] = exc.code
        return result

    if not _manifest_consistent(approval):
        result.update(reason="invalid_manifest", gate_reopened=True, reapproval_required=True)
        return result
    manifest = verify_manifest(repo_root, approval)
    what_changed = _manifest_changes(manifest)
    drifted_paths = sorted(set(what_changed["changed_paths"]) | set(what_changed["missing_paths"]))
    result.update(drifted_paths=drifted_paths, what_changed=what_changed)

    if manifest["reason"] in ("invalid_manifest", "path_escapes_root"):
        result.update(reason=manifest["reason"], gate_reopened=True, reapproval_required=True)
    elif changes:
        result.update(
            reason="architecture_change_requires_reapproval",
            gate_reopened=True,
            reapproval_required=True,
            architecture_changes=changes,
        )
    else:
        result.update(
            ok=True,
            reason="living_spec_updated" if drifted_paths else "gate_approved",
            architecture_changes=[],
            manifest_sha256=approval["manifest_sha256"],
        )
    return result


def summarize_sprint_changes(
    repo_root: Path | str,
    approval: dict,
    current_paths: Sequence[str] | None = None,
    *,
    architecture_changes: Sequence[str] = (),
) -> dict:
    result = {
        "ok": False,
        "reason": "invalid_manifest",
        "changed_paths": [],
        "missing_paths": [],
        "added_paths": [],
        "reapproval_required": False,
        "architecture_changes": [],
    }
    try:
        changes = _normalize_architecture_changes(architecture_changes)
    except PoGateError as exc:
        result["reason"] = exc.code
        return result

    if not _manifest_consistent(approval):
        result.update(reason="invalid_manifest", reapproval_required=True)
        return result
    manifest = verify_manifest(repo_root, approval)
    result.update(_manifest_changes(manifest))
    if manifest["reason"] in ("invalid_manifest", "path_escapes_root"):
        result.update(reason=manifest["reason"], reapproval_required=True)
        return result

    added_paths = []
    if current_paths is not None:
        if not _valid_path_sequence(current_paths):
            result["reason"] = "invalid_manifest_path"
            return result
        approved_paths = {entry["path"] for entry in approval["files"]}
        added_paths = sorted(set(current_paths) - approved_paths)
        if added_paths:
            try:
                root = _resolve_directory(repo_root)
                for path in added_paths:
                    _resolve_repo_path(root, path)
            except PoGateError as exc:
                result.update(
                    reason=exc.code,
                    reapproval_required=exc.code == "path_escapes_root",
                )
                return result
            except (OSError, RuntimeError):
                result["reason"] = "invalid_manifest_path"
                return result

    if changes:
        reason = "architecture_change_requires_reapproval"
    elif result["changed_paths"] or result["missing_paths"] or added_paths:
        reason = "sprint_changes_summarized"
    else:
        reason = "no_changes"
    result.update(
        ok=True,
        reason=reason,
        added_paths=added_paths,
        reapproval_required=bool(changes),
        architecture_changes=changes,
    )
    return result


def check_pr_oracle_separation(
    changed_paths: Sequence[str],
    oracle_paths: Sequence[str],
    *,
    author_family: str,
    reviewer_family: str | None = None,
    cross_family_approved: bool = False,
) -> dict:
    if not _valid_path_sequence(changed_paths) or not _valid_path_sequence(oracle_paths):
        return {"ok": False, "reason": "invalid_manifest_path"}

    changed = set(changed_paths)
    oracles = set(oracle_paths)
    touched_oracles = sorted(changed & oracles)
    touched_impl = sorted(changed - oracles)
    requires_review = bool(touched_oracles and touched_impl)
    result = {
        "ok": True,
        "reason": "pr_separation_satisfied",
        "requires_cross_family_review": requires_review,
        "touched_oracles": touched_oracles,
        "touched_impl": touched_impl,
    }
    if not requires_review:
        return result

    author = author_family.strip().lower() if isinstance(author_family, str) else ""
    reviewer = reviewer_family.strip().lower() if isinstance(reviewer_family, str) else ""
    if (
        author not in {"", "unknown"}
        and reviewer not in {"", "unknown"}
        and author != reviewer
        and cross_family_approved is True
    ):
        result["reason"] = "cross_family_review_verified"
    else:
        result.update(ok=False, reason="same_pr_oracle_and_code_requires_cross_family_review")
    return result


def _valid_tolerance(value: object) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and 0.0 <= value <= 0.05
    )


def lock_oracle_bundle(
    repo_root: Path | str,
    *,
    journey_paths: Sequence[str],
    contract_paths: Sequence[str] = (),
    visual_paths: Sequence[str] = (),
    config_paths: Sequence[str] = (),
    max_diff_pixel_ratio: float = 0.02,
    approved_by: str,
    head_sha: str,
) -> dict:
    if not journey_paths:
        raise PoGateError("missing_journey_oracles")
    if not _valid_tolerance(max_diff_pixel_ratio):
        raise PoGateError("invalid_visual_tolerance")
    if not _matches(_SHA1, head_sha):
        raise PoGateError("invalid_head_sha")
    if not _nonblank(approved_by):
        raise PoGateError("invalid_actor")

    layers = {}
    for name, paths in zip(
        _ORACLE_LAYERS, (journey_paths, contract_paths, visual_paths, config_paths), strict=True
    ):
        if not _valid_path_sequence(paths):
            raise PoGateError("invalid_manifest_path")
        layers[name] = sorted(set(paths))

    root = _resolve_directory(repo_root)
    manifest = _collect_manifest(
        root,
        [path for paths in layers.values() for path in paths],
        scan_paths=frozenset(layers["journeys"] + layers["config"]),
    )
    return {
        "schema_version": 1,
        "head_sha": head_sha,
        "approved_by": approved_by.strip(),
        "max_diff_pixel_ratio": float(max_diff_pixel_ratio),
        "ci_update_snapshots_forbidden": True,
        "layers": layers,
        **manifest,
    }


def diff_oracle_bundle(
    repo_root: Path | str, lock: dict, current_paths: Sequence[str] | None = None
) -> dict:
    result = {"ok": False, "changed": [], "missing": [], "added": []}
    entries = _manifest_entries(lock)
    if entries is None:
        return result

    manifest = verify_manifest(repo_root, lock)
    result.update(changed=manifest["drifted_paths"], missing=manifest["missing_paths"])
    if current_paths is not None:
        if not _valid_path_sequence(current_paths):
            return result
        result["added"] = sorted(set(current_paths).difference(entries))

    result["ok"] = manifest["ok"] and not result["added"]
    return result


def verify_oracle_bundle(repo_root: Path | str, lock: dict) -> dict:
    result = {
        "ok": False,
        "reason": "invalid_oracle_lock",
        "drifted_paths": [],
        "missing_paths": [],
    }
    if not isinstance(lock, dict):
        return result
    if (
        type(lock.get("schema_version")) is not int
        or lock["schema_version"] != 1
        or lock.get("ci_update_snapshots_forbidden") is not True
        or not _valid_tolerance(lock.get("max_diff_pixel_ratio"))
        or not _matches(_SHA1, lock.get("head_sha"))
        or not _nonblank(lock.get("approved_by"))
    ):
        return result

    layers = lock.get("layers")
    if not isinstance(layers, dict) or layers.keys() != set(_ORACLE_LAYERS):
        return result
    if not layers["journeys"] or any(
        not isinstance(paths, list) or not all(_clean_path(path) for path in paths)
        for paths in layers.values()
    ):
        return result

    manifest = verify_manifest(repo_root, lock)
    result.update(
        reason=manifest["reason"],
        drifted_paths=manifest["drifted_paths"],
        missing_paths=manifest["missing_paths"],
    )
    entries = _manifest_entries(lock)
    if entries is None:
        return result
    if {path for paths in layers.values() for path in paths} != entries.keys():
        result["reason"] = "invalid_oracle_lock"
        return result

    try:
        root = _resolve_directory(repo_root)
    except PoGateError:
        return result

    scan_paths = sorted(set(layers["journeys"]) | set(layers["config"]))
    drifted_paths = set(result["drifted_paths"])
    missing_paths = set(result["missing_paths"])
    forbidden = False
    for path in scan_paths:
        try:
            data = _read_file(root, path)
        except PoGateError as exc:
            if exc.code == "path_escapes_root":
                drifted_paths.add(path)
            else:
                missing_paths.add(path)
            continue
        if hashlib.sha256(data).hexdigest() != entries[path].lower():
            drifted_paths.add(path)
        if _SNAPSHOT_UPDATE.search(data):
            forbidden = True

    result.update(drifted_paths=sorted(drifted_paths), missing_paths=sorted(missing_paths))
    if forbidden:
        result["reason"] = "snapshot_update_forbidden_in_ci"
    elif drifted_paths or missing_paths:
        result["reason"] = "manifest_drifted"
    elif manifest["ok"]:
        result.update(ok=True, reason="oracle_bundle_valid")
    return result


def evaluate_canary_state(state: dict, *, caps: dict | None = None) -> dict:
    limits = DEFAULT_CANARY_CAPS.copy()
    if caps is not None:
        if not isinstance(caps, dict):
            raise PoGateError("invalid_canary_caps")
        limits.update(caps)
    if any(isinstance(value, bool) or not isinstance(value, int) or value <= 0
           for value in limits.values()):
        raise PoGateError("invalid_canary_caps")

    blocked = {"ok": False, "status": "blocked", "preserve_evidence": True}
    if not isinstance(state, dict):
        return {**blocked, "reason": "invalid_canary_state"}
    if state.get("stopped") is True:
        return {**blocked, "reason": "canary_stopped"}
    if (
        state.get("checklist_modified_by_simulated_owner") is True
        or state.get("oracle_modified_by_simulated_owner") is True
    ):
        return {**blocked, "reason": "simulated_owner_self_dealing_blocked"}

    for metric, cap in (
        ("interview_rounds", "max_interview_rounds"),
        ("elapsed_s", "max_elapsed_s"),
        ("tokens_used", "max_tokens"),
        ("max_story_attempts", "max_attempts_per_story"),
        ("no_progress_cycles", "max_no_progress_cycles"),
    ):
        value = state.get(metric, 0)
        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not 0 <= value < float("inf")
            or (metric != "elapsed_s" and not isinstance(value, int))
        ):
            return {**blocked, "reason": "invalid_canary_state"}
        if value > limits[cap] or (metric == "no_progress_cycles" and value == limits[cap]):
            return {**blocked, "reason": f"{cap}_exceeded", "cap_hit": cap}

    if state.get("owner_accepted") is True:
        build_sha = state.get("build_sha")
        if (
            state.get("frozen_checklist_passed") is not True
            or not _matches(_SHA1, build_sha)
            or build_sha != state.get("accepted_build_sha")
            or state.get("oracle_verified") is not True
        ):
            return {**blocked, "reason": "releasability_gate_unmet"}
        return {
            "ok": True,
            "status": "releasable",
            "reason": "canary_releasable",
            "build_sha": build_sha,
            "preserve_evidence": True,
        }
    return {"ok": True, "status": "running", "reason": "within_caps", "preserve_evidence": True}


def stop_canary(
    state: dict, *, reason: str = "operator_stop", actor: str = "mark"
) -> dict:
    return {
        **state,
        "stopped": True,
        "stop_reason": reason,
        "stopped_by": actor,
        "status": "blocked",
        "preserve_evidence": True,
    }


def _load_cli_input(path: str) -> object:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as exc:
        raise PoGateError("invalid_json_file") from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="output JSON (the default)")
    commands = parser.add_subparsers(dest="command", required=True)

    constitution = commands.add_parser("constitution")
    constitution.add_argument("--project", required=True)
    spec = commands.add_parser("validate-spec")
    spec.add_argument("--spec-dir", required=True)
    manifest = commands.add_parser("manifest")
    manifest.add_argument("--repo-root", required=True)
    manifest.add_argument("paths", nargs="+")
    oracle = commands.add_parser("verify-oracle")
    oracle.add_argument("--repo-root", required=True)
    oracle.add_argument("--lock-file", required=True)
    canary = commands.add_parser("eval-canary")
    canary.add_argument("--state-file", required=True)
    separation = commands.add_parser("check-pr-separation")
    separation.add_argument("--pr-file", required=True)
    for command in (constitution, spec, manifest, oracle, canary, separation):
        command.add_argument("--json", action="store_true", help="output JSON (the default)")

    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code == 0 else 2

    try:
        if args.command == "constitution":
            result = {"constitution": constitution_template(args.project)}
        elif args.command == "validate-spec":
            result = validate_spec_kit_dir(args.spec_dir)
        elif args.command == "manifest":
            result = compute_manifest(args.repo_root, args.paths)
        elif args.command == "verify-oracle":
            result = verify_oracle_bundle(args.repo_root, _load_cli_input(args.lock_file))
        elif args.command == "check-pr-separation":
            pr = _load_cli_input(args.pr_file)
            if not isinstance(pr, dict):
                raise PoGateError("invalid_manifest_path")
            result = check_pr_oracle_separation(
                pr.get("changed_paths"),
                pr.get("oracle_paths"),
                author_family=pr.get("author_family"),
                reviewer_family=pr.get("reviewer_family"),
                cross_family_approved=pr.get("cross_family_approved", False),
            )
        else:
            result = evaluate_canary_state(_load_cli_input(args.state_file))
    except PoGateError as exc:
        result = {"ok": False, "reason": exc.code}

    print(json.dumps(result, sort_keys=True))
    return 0 if result.get("ok", True) else 1


if __name__ == "__main__":
    raise SystemExit(main())
