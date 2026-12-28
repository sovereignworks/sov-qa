"""Tests enforcing that mirror_only_repos is mirrored locally but refused for PR review checks."""
from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from sov_qa import adjudication
from sov_qa.review_direct import (
    assert_direct_review_repo,
    load_direct_review_repos,
)
from sov_qa.review_direct import (
    main as review_direct_main,
)

MIRROR_SYNC = Path(__file__).resolve().parent.parent / "tools" / "sov-mirror-sync"


def _run_mirror_list(cfg_path: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(MIRROR_SYNC), str(cfg_path), "--list-only"],
        capture_output=True,
        text=True,
        check=False,
    )


class TestMirrorOnlyRepos(unittest.TestCase):
    def test_mirror_sync_selects_mirror_only_repo_while_review_direct_and_adjudication_refuse_it(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "enrolled.json"
            cfg.write_text(
                json.dumps({
                    "owner": "sovereignworks",
                    "external_product_repos": ["the-infinite-codex"],
                    "council_readonly_repos": ["sov-agent"],
                    "mirror_only_repos": ["sov-console", "sov-agent"],
                }),
                encoding="utf-8",
            )
            listed = _run_mirror_list(cfg)
            self.assertEqual(listed.returncode, 0, msg=listed.stderr)
            self.assertEqual(
                listed.stdout.splitlines(),
                [
                    "sovereignworks the-infinite-codex",
                    "sovereignworks sov-agent",
                    "sovereignworks sov-console",
                ],
            )

            enrolled = load_direct_review_repos(cfg)
            self.assertEqual(
                enrolled["direct_review_repos"],
                ("the-infinite-codex", "sov-agent"),
            )
            with self.assertRaisesRegex(
                PermissionError,
                r"^repo_not_enrolled_for_direct_review:sovereignworks/sov-console$",
            ):
                assert_direct_review_repo("sovereignworks/sov-console", enrolled)

            raw_cfg = json.loads(cfg.read_text(encoding="utf-8"))
            self.assertNotIn("sovereignworks/sov-console", adjudication._enrolled_repo_set(raw_cfg))

    def test_sole_mirror_only_key_is_mirrored_and_refused_by_review_direct_cli(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg = tmp / "enrolled.json"
            cfg.write_text(
                json.dumps({
                    "owner": "sovereignworks",
                    "mirror_only_repos": ["sov-bt"],
                }),
                encoding="utf-8",
            )
            tok = tmp / "tok"
            tok.write_text("dummy-token-not-used\n", encoding="utf-8")
            tok.chmod(0o600)

            listed = _run_mirror_list(cfg)
            self.assertEqual(listed.returncode, 0, msg=listed.stderr)
            self.assertEqual(listed.stdout.splitlines(), ["sovereignworks sov-bt"])

            enrolled = load_direct_review_repos(cfg)
            self.assertEqual(enrolled["direct_review_repos"], ())
            self.assertNotIn(
                "sovereignworks/sov-bt",
                adjudication._enrolled_repo_set(json.loads(cfg.read_text(encoding="utf-8"))),
            )
            with self.assertRaisesRegex(
                PermissionError,
                r"^repo_not_enrolled_for_direct_review:sovereignworks/sov-bt$",
            ):
                review_direct_main([
                    "--repo",
                    "sovereignworks/sov-bt",
                    "--pr",
                    "1",
                    "--author-family",
                    "anthropic",
                    "--enrolled-repos",
                    str(cfg),
                    "--github-token-file",
                    str(tok),
                    "--agent-token-file",
                    str(tok),
                ])

    def test_mirror_sync_rejects_owner_mismatch_and_non_list_mirror_only_repos(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            bad_owner = tmp / "bad_owner.json"
            bad_owner.write_text(
                json.dumps({
                    "owner": "sovereignworks",
                    "mirror_only_repos": ["evil-org/sov-bt"],
                }),
                encoding="utf-8",
            )
            res_owner = _run_mirror_list(bad_owner)
            self.assertNotEqual(res_owner.returncode, 0)
            self.assertIn("enrolled_entry_owner_mismatch", res_owner.stderr)

            bad_type = tmp / "bad_type.json"
            bad_type.write_text(
                json.dumps({
                    "owner": "sovereignworks",
                    "mirror_only_repos": "sov-bt",
                }),
                encoding="utf-8",
            )
            res_type = _run_mirror_list(bad_type)
            self.assertNotEqual(res_type.returncode, 0)
            self.assertIn("invalid_mirror_only_repos", res_type.stderr)

            bad_mode = subprocess.run(
                ["bash", str(MIRROR_SYNC), str(bad_type), "--bogus"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(bad_mode.returncode, 2)


if __name__ == "__main__":
    unittest.main()
