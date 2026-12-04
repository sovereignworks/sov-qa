import tempfile
import unittest
from pathlib import Path

from sov_qa.author_job import build_author_prompt


def _write(root, rel, data):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, bytes):
        path.write_bytes(data)
    else:
        path.write_text(data, encoding="utf-8")


def _prompt(workspace, title):
    return build_author_prompt({"title": title, "body": title}, workspace=workspace)


class AuthorContextPackTests(unittest.TestCase):
    def test_sorted_ranking_and_skipped_entries(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            ws.mkdir()
            _write(ws, "src/zebra_quixote.py", "zebra quixote lantern\nTOP_MARKER = 1\n")
            _write(ws, "src/alpha_plain.py", "zebra\nPLAIN_MARKER = 1\n")
            _write(ws, ".git/ghost.py", "zebra quixote lantern\nGIT_MARKER = 1\n")
            _write(ws, "__pycache__/ghost.py", "zebra quixote lantern\nCACHE_MARKER = 1\n")
            _write(ws, ".hidden/ghost.py", "zebra quixote lantern\nHIDDEN_MARKER = 1\n")
            outside = Path(tmp) / "outside.py"
            outside.write_text("zebra quixote lantern\nOUTSIDE_MARKER = 1\n", encoding="utf-8")
            (ws / "linked.py").symlink_to(outside)
            prompt = _prompt(ws, "zebra quixote lantern")
            self.assertIn("Repo files:", prompt)
            listing = prompt.split("Repo files:", 1)[1].split("Repo source excerpts", 1)[0].strip().splitlines()
            self.assertEqual(listing, ["src/alpha_plain.py", "src/zebra_quixote.py"])
            self.assertLess(prompt.index("--- src/zebra_quixote.py ---"), prompt.index("--- src/alpha_plain.py ---"))
            for absent in ("GIT_MARKER", "CACHE_MARKER", "HIDDEN_MARKER", "OUTSIDE_MARKER", "linked.py"):
                self.assertNotIn(absent, prompt)

    def test_byte_cap_large_and_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            ws.mkdir()
            rels = [f"cap/cap_{i}.py" for i in range(5)]
            for i, rel in enumerate(rels):
                body = "capstone\n" + f"CAP_MARKER_{i}\n" + ("\u00e9" * 100 + "\n") * 145
                self.assertLess(len(body.encode("utf-8")), 45_000)
                self.assertGreater(len(body.encode("utf-8")), len(body))
                _write(ws, rel, body)
            _write(ws, "cap/oversize.py", "capstone\n" + "z" * 46_000 + "OVERSIZE_TAIL\n")
            _write(ws, "cap/binary.py", b"capstone\x00BINARY_MARKER\n")
            prompt = _prompt(ws, "capstone")
            self.assertIn("Repo files:", prompt)
            excerpts = prompt.split("Repo source excerpts", 1)[1]
            excerpts_body = excerpts
            excerpts_bytes = len(excerpts.encode("utf-8"))
            cap4_content = "capstone\n" + "CAP_MARKER_4\n" + ("\u00e9" * 100 + "\n") * 145
            excluded_block = f"--- cap/cap_4.py ---\n{cap4_content}\n--- end cap/cap_4.py ---"
            excluded_block_bytes = len(excluded_block.encode("utf-8"))
            self.assertGreater(excerpts_bytes, 90_000)
            self.assertGreater(excerpts_bytes + 1 + excluded_block_bytes, 120_000)
            self.assertLessEqual(excerpts_bytes, 120_000)
            self.assertGreater(excerpts_bytes, len(excerpts_body))
            self.assertLess(len(excerpts_body) + 1 + len(excluded_block), 120_000)
            present = [
                i
                for i, rel in enumerate(rels)
                if f"--- {rel} ---" in excerpts and f"CAP_MARKER_{i}" in excerpts
            ]
            missing = [
                i
                for i, rel in enumerate(rels)
                if f"--- {rel} ---" not in excerpts and f"CAP_MARKER_{i}" not in excerpts
            ]
            self.assertGreaterEqual(len(present), 3, present)
            self.assertGreaterEqual(len(missing), 1, missing)
            self.assertNotIn("--- cap/cap_4.py ---", excerpts)
            self.assertNotIn("CAP_MARKER_4", excerpts)
            self.assertNotIn("OVERSIZE_TAIL", prompt)
            self.assertNotIn("--- cap/oversize.py ---", prompt)
            self.assertNotIn("BINARY_MARKER", prompt)
            self.assertNotIn("--- cap/binary.py ---", prompt)

    def test_privacy_literals_omitted_clean_kept(self):
        ip4 = "".join(["10", ".", "0", ".", "0", ".", "1"])
        ip6 = ":" * 2 + "1"
        token = "ghp" + "_" + "a" * 20
        pem = "-" * 5 + "BEGIN PRIVATE KEY" + "-" * 5
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            ws.mkdir()
            _write(ws, "dirty_ip.py", f"harborlight\nA = '{ip4}'\n")
            _write(ws, "dirty_v6.py", f"harborlight\nA = '{ip6}'\n")
            _write(ws, "dirty_token.py", f"harborlight\nA = '{token}'\n")
            _write(ws, "dirty_pem.py", f"harborlight\nA = '{pem}'\n")
            _write(ws, "clean.py", "harborlight\nCLEAN_VALUE = 42\n")
            prompt = _prompt(ws, "harborlight")
            self.assertIn("Repo files:", prompt)
            for rel in ("dirty_ip.py", "dirty_v6.py", "dirty_token.py", "dirty_pem.py"):
                self.assertIn(f"--- {rel} [omitted: contains privacy-filtered literal] ---", prompt)
            for secret in (ip4, ip6, token, pem):
                self.assertNotIn(secret, prompt)
            self.assertIn("CLEAN_VALUE = 42", prompt)

    def test_invalid_workspaces_omit_context(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            ws.mkdir()
            _write(ws, "ok.py", "validtoken\nOK_VALUE = 1\n")
            good = _prompt(ws, "validtoken")
            self.assertIn("Repo files:", good)
            self.assertIn("OK_VALUE = 1", good)
            real = Path(tmp) / "real"
            real.mkdir()
            _write(real, "ok.py", "validtoken\nOK_VALUE = 1\n")
            link = Path(tmp) / "link"
            link.symlink_to(real, target_is_directory=True)
            for bad in (None, Path(tmp) / "missing", link):
                prompt = _prompt(bad, "validtoken")
                self.assertNotIn("Repo files:", prompt)
                self.assertNotIn("Repo source excerpts", prompt)
                self.assertNotIn("OK_VALUE", prompt)

    def test_fallback_and_protected_skips(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            ws.mkdir()
            _write(ws, "tiny_a.py", "VALUE_A = 1\n")
            _write(ws, "tiny_b.py", "VALUE_B = 2\n")
            _write(ws, "tests/test_tiny.py", "VALUE_TEST = 3\n")
            _write(ws, "sov-program.toml", "VALUE_TOML = 4\n")
            _write(ws, ".github/work.py", "VALUE_GH = 5\n")
            _write(ws, "credentials.py", "VALUE_CRED = 6\n")
            prompt = _prompt(ws, "obscure wombat juggling")
            self.assertIn("Repo files:", prompt)
            self.assertIn("VALUE_A = 1", prompt)
            self.assertIn("VALUE_B = 2", prompt)
            for absent in ("VALUE_TEST", "VALUE_GH", "VALUE_CRED"):
                self.assertNotIn(absent, prompt)
            excerpts = prompt.split("Repo source excerpts", 1)[1]
            self.assertNotIn("sov-program.toml", excerpts)
            self.assertNotIn("VALUE_TOML", excerpts)


if __name__ == "__main__":
    unittest.main()
