"""Role-separated Agile closure helper executed under sovworks-ship."""
from __future__ import annotations

import json
import sys
from typing import Any

from sov_qa.http_util import AgileClient, load_token_file


def close_story_in_agile(req: dict[str, Any], *, token_file: str = "/etc/sovworks/agile_token_ship") -> dict[str, Any]:
    """Idempotently record main_verify evidence, local delivery, review merge, and verified transition."""
    agile = AgileClient(load_token_file(token_file))
    sid = str(req["story_id"])
    repo = str(req["repo"])
    merge_sha = str(req["merge_sha"])
    head_sha = str(req["head_sha"])
    smoke_hash = str(req["smoke_hash"])
    review_id = req.get("review_id")

    hist = agile.rpc("story_history", story_id=sid)
    existing_dlv = next(
        (
            d
            for d in reversed(hist.get("deliveries") or [])
            if d.get("status") == "verified" and d.get("repo") == repo and d.get("commit_sha") == merge_sha
        ),
        None,
    )
    existing_ev = next(
        (
            e
            for e in reversed(hist.get("evidence") or [])
            if e.get("kind") == "main_verify" and e.get("artifact_sha256") == smoke_hash and e.get("passed")
        ),
        None,
    )
    ev_id = (
        existing_ev["id"]
        if existing_ev is not None
        else agile.rpc(
            "record_evidence",
            story_id=sid,
            kind="main_verify",
            environment="local",
            passed=True,
            summary=f"Clean origin/main verified sha={merge_sha[:12]} rc=0",
            exit_code=0,
            artifact_sha256=smoke_hash,
        )["id"]
    )
    dlv_id = (
        existing_dlv["id"]
        if existing_dlv is not None
        else agile.rpc(
            "record_delivery",
            story_id=sid,
            repo=repo,
            commit_sha=merge_sha,
            environment="local",
            status="verified",
            evidence_ids=[ev_id],
        )["id"]
    )
    rev_merged = _reconcile_review_merge(agile, hist, review_id=review_id, merge_sha=merge_sha, head_sha=head_sha)
    hist2 = agile.rpc("story_history", story_id=sid)
    st = (hist2.get("story") or {}).get("status")
    if st == "in_review":
        agile.rpc(
            "transition_story",
            story_id=sid,
            new_status="verified",
            reason=f"Merged {merge_sha[:12]} and verified on clean origin/main",
        )
        st = "verified"
    return {"evidence_id": ev_id, "delivery_id": dlv_id, "review_merged": rev_merged, "final_status": st}


def _reconcile_review_merge(
    agile: Any,
    hist: dict[str, Any],
    *,
    review_id: Any,
    merge_sha: str,
    head_sha: str,
) -> bool:
    if not review_id:
        return False
    rev_row = next((r for r in (hist.get("reviews") or []) if r.get("id") == review_id), None)
    if rev_row is None or rev_row.get("status") != "merged" or rev_row.get("merge_sha") != merge_sha:
        agile.rpc("record_review_merge", review_id=review_id, merge_sha=merge_sha, current_target_sha=head_sha)
    return True


def main() -> int:
    req = json.loads(sys.stdin.read())
    print(json.dumps(close_story_in_agile(req)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
