"""Real-process deploy reconciliation regressions for Astra Architect's a7058701 Finding 1."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from sov_qa import ship as ship_mod
from sov_qa.ship import GITHUB_ACTIONS_APP_ID, ship_pr

HEAD_SHA = "1" * 40
MERGE_SHA = "c" * 40


class _FileGH:
    token = "disposable-token"

    def __init__(self, state_path: Path) -> None:
        self.state_path = state_path

    def _load(self) -> dict[str, Any]:
        return json.loads(self.state_path.read_text(encoding="utf-8"))

    def get_pr(self, owner: str, repo: str, number: int) -> dict[str, Any]:
        return dict(self._load()["pr"])

    def list_pr_files(self, owner: str, repo: str, number: int) -> list[str]:
        return ["app.py"]

    def list_check_runs(self, owner: str, repo: str, sha: str) -> list[dict[str, Any]]:
        return [
            {"id": 1, "name": "test", "app_id": GITHUB_ACTIONS_APP_ID, "status": "completed", "conclusion": "success"},
            {"id": 2, "name": "sov-qa/review", "app_id": 6105695, "status": "completed", "conclusion": "success"},
        ]

    def merge_pr(self, owner: str, repo: str, number: int, **kw: Any) -> dict[str, Any]:
        data = self._load()
        data["pr"]["merged"] = True
        data["pr"]["merge_commit_sha"] = MERGE_SHA
        self.state_path.write_text(json.dumps(data) + "\n", encoding="utf-8")
        return {"merged": True, "sha": MERGE_SHA}


def _run_child(state_dir: Path, mode: str) -> int:
    gh = _FileGH(state_dir / "gh.json")
    prov_dir = state_dir / "prov"
    count_file, live_file = state_dir / "deploy_count.txt", state_dir / "live_sha.txt"
    deploy_cmd = [
        sys.executable, "-c",
        f"from pathlib import Path; cf = Path({str(count_file)!r}); cf.write_text(str(int(cf.read_text()) + 1)); Path({str(live_file)!r}).write_text({MERGE_SHA!r})",
    ]
    smoke_cmds = {
        "crash_before_receipt": [sys.executable, "-c", "print('unused')"],
        "verified_sha": [sys.executable, "-c", f"from pathlib import Path; print('live=' + Path({str(live_file)!r}).read_text().strip()[:12])"],
        "unavailable_smoke": [sys.executable, "-c", "import sys; print('connection refused'); sys.exit(1)"],
        "generic_healthy": [sys.executable, "-c", "print('healthy')"],
        "idempotent_target": [sys.executable, "-c", "print('healthy')"],
    }
    cfg = {
        "environment": "disposable-uat",
        "deploy_cmd": deploy_cmd,
        "smoke_cmd": smoke_cmds[mode],
        "deploy_timeout_s": 10.0,
        "smoke_timeout_s": 10.0,
        "idempotent_deploy": mode == "idempotent_target",
    }
    enrolled = {"owner": "sovereignworks", "external_product_repos": ("demo",)}
    req = {"test": {GITHUB_ACTIONS_APP_ID}, "sov-qa/review": {6105695}}

    if mode == "crash_before_receipt":
        with mock.patch.object(ship_mod, "_write_receipt_file", side_effect=lambda *a, **k: os._exit(42)):
            ship_pr(repo_slug="sovereignworks/demo", pr_number=10, enrolled=enrolled, gh=gh, mirror_dir=state_dir, required_checks=req, deploy_config_override=cfg, provenance_dir=prov_dir)  # type: ignore[arg-type]
        return 0

    res = ship_pr(repo_slug="sovereignworks/demo", pr_number=10, enrolled=enrolled, gh=gh, mirror_dir=state_dir, required_checks=req, deploy_config_override=cfg, provenance_dir=prov_dir)  # type: ignore[arg-type]
    (state_dir / f"res_{mode}.json").write_text(json.dumps(res) + "\n", encoding="utf-8")
    return 0


class TestPhase3DeployIdempotency(unittest.TestCase):
    def _seed_and_crash_before_receipt(self, sd: Path) -> None:
        (sd / "deploy_count.txt").write_text("0", encoding="utf-8")
        (sd / "live_sha.txt").write_text("old", encoding="utf-8")
        (sd / "gh.json").write_text(
            json.dumps({"pr": {"base": {"ref": "main"}, "head": {"sha": HEAD_SHA}, "merged": False, "merge_commit_sha": None, "body": "Sov-Story-Id: st-1"}}) + "\n",
            encoding="utf-8",
        )
        env = {**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}
        p1 = subprocess.run([sys.executable, __file__, "--child", str(sd), "crash_before_receipt"], env=env, text=True, capture_output=True, check=False, timeout=30)
        self.assertEqual(p1.returncode, 42, p1.stderr)
        self.assertEqual(int((sd / "deploy_count.txt").read_text()), 1)
        self.assertFalse(list((sd / "prov").glob("*")) if (sd / "prov").exists() else [])

    def test_crash_on_entry_to_write_receipt_never_replays_ambiguous_deploy(self) -> None:
        env = {**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}

        # Variant A: unavailable smoke after crash before receipt -> MUST pause ambiguous_deploy_state at 1 deploy call!
        with tempfile.TemporaryDirectory(prefix="sov-p3-dep-") as td:
            sd = Path(td)
            self._seed_and_crash_before_receipt(sd)
            p2 = subprocess.run([sys.executable, __file__, "--child", str(sd), "unavailable_smoke"], env=env, text=True, capture_output=True, check=False, timeout=30)
            self.assertEqual(p2.returncode, 0, p2.stderr)
            res = json.loads((sd / "res_unavailable_smoke.json").read_text(encoding="utf-8"))
            self.assertFalse(res["delivered"])
            self.assertEqual(res["reason"], "ambiguous_deploy_state")
            self.assertEqual(int((sd / "deploy_count.txt").read_text()), 1)

        # Variant B: generic rc=0 healthy with NO SHA after crash before receipt -> MUST pause ambiguous_deploy_state at 1 deploy call!
        with tempfile.TemporaryDirectory(prefix="sov-p3-dep-") as td:
            sd = Path(td)
            self._seed_and_crash_before_receipt(sd)
            p2 = subprocess.run([sys.executable, __file__, "--child", str(sd), "generic_healthy"], env=env, text=True, capture_output=True, check=False, timeout=30)
            self.assertEqual(p2.returncode, 0, p2.stderr)
            res = json.loads((sd / "res_generic_healthy.json").read_text(encoding="utf-8"))
            self.assertFalse(res["delivered"])
            self.assertEqual(res["reason"], "ambiguous_deploy_state")
            self.assertEqual(int((sd / "deploy_count.txt").read_text()), 1)

        # Variant C: verified matching live SHA after crash before receipt -> reconciles at 1 deploy call!
        with tempfile.TemporaryDirectory(prefix="sov-p3-dep-") as td:
            sd = Path(td)
            self._seed_and_crash_before_receipt(sd)
            p2 = subprocess.run([sys.executable, __file__, "--child", str(sd), "verified_sha"], env=env, text=True, capture_output=True, check=False, timeout=30)
            self.assertEqual(p2.returncode, 0, p2.stderr)
            res = json.loads((sd / "res_verified_sha.json").read_text(encoding="utf-8"))
            self.assertTrue(res["delivered"])
            self.assertTrue(res["reconciled_deploy"] and res["deploy_skipped"])
            self.assertEqual(int((sd / "deploy_count.txt").read_text()), 1)

        # Variant D: explicit durable target idempotency (idempotent_deploy=True) permits replay when receipt missing!
        with tempfile.TemporaryDirectory(prefix="sov-p3-dep-") as td:
            sd = Path(td)
            self._seed_and_crash_before_receipt(sd)
            p2 = subprocess.run([sys.executable, __file__, "--child", str(sd), "idempotent_target"], env=env, text=True, capture_output=True, check=False, timeout=30)
            self.assertEqual(p2.returncode, 0, p2.stderr)
            res = json.loads((sd / "res_idempotent_target.json").read_text(encoding="utf-8"))
            self.assertTrue(res["delivered"])
            self.assertEqual(int((sd / "deploy_count.txt").read_text()), 2)

    def test_receipt_persistence_failure_blocks_ambiguous_retry_redeploy(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sov-p3-rfail-") as td:
            sd = Path(td)
            count_file, live_file = sd / "deploy_count.txt", sd / "live_sha.txt"
            count_file.write_text("0", encoding="utf-8")
            live_file.write_text("old", encoding="utf-8")
            (sd / "gh.json").write_text(
                json.dumps({"pr": {"base": {"ref": "main"}, "head": {"sha": HEAD_SHA}, "merged": False, "merge_commit_sha": None, "body": "Sov-Story-Id: st-2"}}) + "\n",
                encoding="utf-8",
            )
            gh = _FileGH(sd / "gh.json")
            unwritable_prov = sd / "not_a_dir"
            unwritable_prov.write_text("blocker", encoding="utf-8")
            enrolled = {"owner": "sovereignworks", "external_product_repos": ("demo",)}
            req = {"test": {GITHUB_ACTIONS_APP_ID}, "sov-qa/review": {6105695}}
            deploy_cmd = [
                sys.executable, "-c",
                f"from pathlib import Path; cf = Path({str(count_file)!r}); cf.write_text(str(int(cf.read_text()) + 1)); Path({str(live_file)!r}).write_text({MERGE_SHA!r})",
            ]
            # Attempt 1: fresh merge applies once, receipt persistence fails (unwritable prov dir), smoke is generic -> 1 deploy call!
            cfg_generic = {"environment": "uat", "deploy_cmd": deploy_cmd, "smoke_cmd": [sys.executable, "-c", "print('healthy')"], "deploy_timeout_s": 10.0, "smoke_timeout_s": 10.0}
            r1 = ship_pr(repo_slug="sovereignworks/demo", pr_number=10, enrolled=enrolled, gh=gh, mirror_dir=sd, required_checks=req, deploy_config_override=cfg_generic, provenance_dir=unwritable_prov)  # type: ignore[arg-type]
            self.assertTrue(r1["provenance_error"])
            self.assertEqual(int(count_file.read_text()), 1)

            # Attempt 2 (reconciled_merge=True, no receipt persisted): generic healthy smoke -> MUST pause ambiguous_deploy_state at 1 deploy call!
            r2 = ship_pr(repo_slug="sovereignworks/demo", pr_number=10, enrolled=enrolled, gh=gh, mirror_dir=sd, required_checks=req, deploy_config_override=cfg_generic, provenance_dir=unwritable_prov)  # type: ignore[arg-type]
            self.assertFalse(r2["delivered"])
            self.assertEqual(r2["reason"], "ambiguous_deploy_state")
            self.assertEqual(int(count_file.read_text()), 1)

            # Attempt 3 (reconciled_merge=True, positive live SHA evidence): reconciles at 1 deploy call!
            cfg_sha = {**cfg_generic, "smoke_cmd": [sys.executable, "-c", f"from pathlib import Path; print(Path({str(live_file)!r}).read_text().strip()[:12])"]}
            r3 = ship_pr(repo_slug="sovereignworks/demo", pr_number=10, enrolled=enrolled, gh=gh, mirror_dir=sd, required_checks=req, deploy_config_override=cfg_sha, provenance_dir=unwritable_prov)  # type: ignore[arg-type]
            self.assertTrue(r3["delivered"] and r3["reconciled_deploy"])
            self.assertEqual(int(count_file.read_text()), 1)

            # Attempt 4: expected={sha} live=<wrong>, contradictory bare SHAs, and receipt + mismatched live SHA MUST all pause ambiguous_deploy_state!
            from sov_qa.policy import load_deploy_config
            (sd / ".sovworks").mkdir(exist_ok=True)
            (sd / ".sovworks" / "deploy.toml").write_text('deploy_cmd = ["true"]\nsmoke_cmd = ["true"]\nidempotent_deploy = "false"\n', encoding="utf-8")
            self.assertFalse(load_deploy_config(sd)["idempotent_deploy"])  # type: ignore[index]
            prov_with_receipt = sd / "prov_rec"
            prov_with_receipt.mkdir(exist_ok=True)
            (prov_with_receipt / f"demo-{MERGE_SHA[:12]}.deployed.json").write_text('{"merge_sha":"' + MERGE_SHA + '"}\n', encoding="utf-8")
            for pdir, smoke_expr in (
                (unwritable_prov, f"print('expected={MERGE_SHA} live=' + 'b'*40)"),
                (prov_with_receipt, f"print('expected={MERGE_SHA} live=' + 'b'*40)"),
                (unwritable_prov, f"print('{MERGE_SHA}\\n' + 'b'*40)"),
                (unwritable_prov, f"print('live={MERGE_SHA}\\n' + 'b'*40)"),
            ):
                cfg_bad = {**cfg_generic, "idempotent_deploy": "false", "smoke_cmd": [sys.executable, "-c", smoke_expr]}
                r_bad = ship_pr(repo_slug="sovereignworks/demo", pr_number=10, enrolled=enrolled, gh=gh, mirror_dir=sd, required_checks=req, deploy_config_override=cfg_bad, provenance_dir=pdir)  # type: ignore[arg-type]
                self.assertFalse(r_bad["delivered"])
                self.assertEqual(r_bad["reason"], "ambiguous_deploy_state")
            self.assertEqual(int(count_file.read_text()), 1)


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--child":
        sys.exit(_run_child(Path(sys.argv[2]), sys.argv[3]))
    unittest.main()
