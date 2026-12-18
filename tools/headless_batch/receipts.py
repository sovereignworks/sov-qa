"""Atomic persistence, pre-gate author receipts, snapshot preservation, and advisory size delegation."""
from __future__ import annotations

import hashlib
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def utc_now() -> str:
    return datetime.now(UTC).isoformat()


def atomic_write_json(path: Path, doc: dict[str, Any]) -> None:
    """Atomically write JSON with fsync + os.replace so crashes never leave torn state."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(f"{path.suffix}.{os.getpid()}.tmp")
    payload = json.dumps(doc, indent=2) + "\n"
    with tmp.open("w", encoding="utf-8") as fh:
        fh.write(payload)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def build_author_callback_binding(
    *,
    story_id: str,
    base_sha: str,
    allowed_files: list[str],
    prompt_sha256: str,
    context_digest: str = "",
) -> dict[str, Any]:
    return {
        "story_id": str(story_id),
        "base_sha": str(base_sha),
        "allowed_files": sorted(str(f) for f in allowed_files),
        "prompt_sha256": str(prompt_sha256),
        "context_digest": str(context_digest),
    }


def run_with_preserved_snapshot(repo_dir: Path, fn: Any, *args: Any, **kwargs: Any) -> Any:
    """Run a complexity checker while preserving tracked complexipy-snapshot.json exact bytes."""
    snap = Path(repo_dir) / "complexipy-snapshot.json"
    existed = snap.exists()
    prev = snap.read_bytes() if existed else None
    try:
        return fn(*args, **kwargs)
    finally:
        if existed:
            if not snap.exists() or snap.read_bytes() != prev:
                snap.write_bytes(prev if prev is not None else b"")
        elif snap.exists():
            snap.unlink()


def classify_advisory_size_violations(
    violations: list[str],
    *,
    classifier: Any,
) -> tuple[list[str], list[str]]:
    """Delegate pure size overruns to the existing QA classifier while keeping real gates blocking."""
    return classifier(list(violations), execution_mode="architect_direct")


def check_allowed_story_files(
    changed_files: list[str],
    allowed_files: list[str],
    *,
    required_files: list[str] | None = None,
) -> tuple[bool, list[str]]:
    """Enforce allowed_files as a ceiling and optional required_files as an explicit subset."""
    allowed = set(allowed_files)
    seen = set(changed_files)
    extra = sorted(f for f in changed_files if f not in allowed)
    missing = sorted(f for f in (required_files or []) if f not in seen)
    issues: list[str] = []
    if extra:
        issues.append(f"out_of_scope_files:{','.join(extra)}")
    if missing:
        issues.append(f"missing_required_files:{','.join(missing)}")
    return (not issues), issues


class AuthorCallbackAgent:
    """Persists reservation BEFORE dispatch and receipt IMMEDIATELY on return (before static checks)."""

    def __init__(
        self,
        inner: Any,
        *,
        receipt_path: Path,
        story_id: str,
        base_sha: str,
        allowed_files: list[str],
        context_digest: str = "",
        probe: dict[str, Any] | None = None,
        explicit_replay_call_id: str = "",
    ) -> None:
        self._inner = inner
        self._receipt_path = Path(receipt_path)
        self._story_id = str(story_id)
        self._base_sha = str(base_sha)
        self._allowed_files = sorted(str(f) for f in allowed_files)
        self._context_digest = str(context_digest)
        self._probe = dict(probe) if probe else None
        self._explicit_replay = str(explicit_replay_call_id or "")
        self._call_seq = 0
        self.receipts: list[dict[str, Any]] = []

    def _round_receipt_path(self) -> Path:
        self._call_seq += 1
        if self._call_seq == 1:
            return self._receipt_path
        stem = f"{self._receipt_path.stem}_r{self._call_seq}{self._receipt_path.suffix}"
        return self._receipt_path.with_name(stem)

    def _make_delivery_meta(self, prompt: str, run: dict[str, Any], *, reused: bool) -> dict[str, Any]:
        patch = str(run.get("workspace_patch") or "")
        meta: dict[str, Any] = {
            "call_id": str(run.get("id") or ""),
            "state": str(run.get("state") or ""),
            "reused_from_receipt": reused,
            "delivered_prompt_sha256": hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
            "delivered_prompt_chars": len(prompt),
            "patch_sha256": hashlib.sha256(patch.encode("utf-8")).hexdigest() if patch else "",
            "changed_files": list(run.get("changed_files") or []),
        }
        if self._probe:
            ans = str(run.get("answer") or "")
            marker = str(self._probe["marker"])
            meta.update({
                "delivered_prompt_has_header": str(self._probe["header"]) in prompt,
                "delivered_prompt_has_marker": marker in prompt,
                "worker_answer_has_marker": marker in ans,
                "marker_in_patch": marker in patch,
                "decoy_present": any(str(d) in prompt for d in self._probe.get("decoys", [])),
            })
        return meta

    def _reuse_existing(self, rpath: Path, binding: dict[str, Any], prompt: str) -> dict[str, Any]:
        self._explicit_replay = ""
        existing = json.loads(rpath.read_text(encoding="utf-8"))
        if existing.get("binding") != binding:
            raise RuntimeError("author_receipt_binding_mismatch_reconcile_required")
        cid = str(existing.get("call_id") or "")
        if existing.get("status") != "returned" or not cid or existing.get("state") != "done":
            raise RuntimeError("ambiguous_author_receipt_reconcile_required")
        run = self._inner.get_call(cid)
        if str(run.get("state") or "") != "done":
            raise RuntimeError("ambiguous_author_receipt_reconcile_required")
        meta = self._make_delivery_meta(prompt, run, reused=True)
        self.receipts.append(meta)
        return run

    def _replay_explicit(self, rpath: Path, binding: dict[str, Any], prompt: str) -> dict[str, Any]:
        cid = self._explicit_replay
        self._explicit_replay = ""
        run = self._inner.get_call(cid)
        if str(run.get("state") or "") != "done":
            raise RuntimeError("ambiguous_author_replay_call_not_done")
        meta = self._make_delivery_meta(prompt, run, reused=True)
        atomic_write_json(rpath, {"status": "returned", "binding": binding, "recorded_at": utc_now(), **meta})
        self.receipts.append(meta)
        return run

    def call_and_wait(self, payload: dict[str, Any], **kw: Any) -> dict[str, Any]:
        rpath = self._round_receipt_path()
        prompt = str(payload.get("prompt") or "")
        prompt_sha = hashlib.sha256(prompt.encode("utf-8")).hexdigest()
        binding = build_author_callback_binding(
            story_id=self._story_id,
            base_sha=self._base_sha,
            allowed_files=self._allowed_files,
            prompt_sha256=prompt_sha,
            context_digest=self._context_digest,
        )
        if rpath.is_file():
            return self._reuse_existing(rpath, binding, prompt)
        if self._explicit_replay:
            return self._replay_explicit(rpath, binding, prompt)
        atomic_write_json(rpath, {
            "status": "reserved",
            "binding": binding,
            "call_id": "",
            "state": "reserved",
            "reserved_at": utc_now(),
        })
        run = self._inner.call_and_wait(payload, **kw)
        meta = self._make_delivery_meta(prompt, run, reused=False)
        atomic_write_json(rpath, {"status": "returned", "binding": binding, "recorded_at": utc_now(), **meta})
        self.receipts.append(meta)
        return run

    def get_attestation(self, cid: str) -> Any:
        return self._inner.get_attestation(cid)

    def get_call(self, cid: str) -> Any:
        return self._inner.get_call(cid)

    def is_family_healthy(self, fam: str) -> Any:
        return self._inner.is_family_healthy(fam)
