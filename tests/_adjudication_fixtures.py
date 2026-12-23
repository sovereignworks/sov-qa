"""Shared fake Agile/GitHub test fixtures for trusted adjudication tests."""
from __future__ import annotations

from typing import Any

from sov_qa.base_revalidation import SOVWORKS_REVIEWER_APP_ID


class _FakeAgile:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self.rows = list(rows)
        self.last_args: dict[str, Any] = {}

    def rpc(self, op: str, **args: Any) -> Any:
        assert op == "list_handoffs"
        self.last_args = dict(args)
        rec = args.get("recipient")
        ref = args.get("ref_id")
        return [
            r for r in self.rows
            if (rec is None or r.get("recipient") == rec) and (ref is None or r.get("ref_id") == ref)
        ]


class _FakeGH:
    def __init__(
        self, shas: dict[str, str], *, files: list[str] | None = None,
        checks: list[dict[str, Any]] | None = None, reviews: list[dict[str, Any]] | None = None,
        labels: list[dict[str, str]] | None = None, state: str = "open",
    ) -> None:
        self.shas = shas
        self.files = files or ["tools/runner.py"]
        self.checks = list(checks) if checks is not None else [
            {"id": 101, "name": "gate-guard", "app_id": 15368, "status": "completed", "conclusion": "success"},
            {"id": 102, "name": "test", "app_id": 15368, "status": "completed", "conclusion": "success"},
        ]
        self.reviews = list(reviews or [])
        self.labels = list(labels or [])
        self.state = state
        self.posted_checks: list[dict[str, Any]] = []
        self.next_check_id = 900

    def get_pr(self, owner: str, repo: str, number: int) -> dict[str, Any]:
        return {
            "state": self.state, "merged": False, "labels": self.labels,
            "user": {"login": "sovworks-builder[bot]"},
            "head": {"sha": self.shas["head_sha"]}, "base": {"sha": self.shas["base_sha"], "ref": "main"},
        }

    def list_pr_file_patches(self, owner: str, repo: str, number: int) -> list[dict[str, Any]]:
        return [{"filename": f} for f in self.files]

    def list_check_runs(self, owner: str, repo: str, sha: str) -> list[dict[str, Any]]:
        return list(self.checks)

    def list_pr_reviews(self, owner: str, repo: str, number: int) -> list[dict[str, Any]]:
        return list(self.reviews)

    def create_check_run(self, owner: str, repo: str, **kw: Any) -> dict[str, Any]:
        cid = self.next_check_id
        self.next_check_id += 1
        rec = {
            "id": cid, "name": kw["name"], "app_id": SOVWORKS_REVIEWER_APP_ID,
            "status": "completed", "conclusion": kw["conclusion"],
            "output_summary": kw["summary"],
        }
        self.posted_checks.append(rec)
        self.checks.append(rec)
        return rec
