import inspect
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from sov_qa import author_job
from sov_qa.author_job import _unwrap_payload, build_author_prompt, main, run_author_job, run_story_authoring

ENV = {"GIT_AUTHOR_NAME": "T", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "T", "GIT_COMMITTER_EMAIL": "t@t"}

def git(*args, cwd=None):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True, env={**os.environ, **ENV})

class SpyAgile:
    def __init__(self, stories=None):
        self._stories = list(stories or [])
        self.status_calls = []
    def __getattr__(self, name):
        if name.startswith(("update", "set_", "transition", "mark", "post", "create")):
            def record(*a, **k):
                self.status_calls.append((name, a, k))
                return {}
            return record
        if "stories" in name or name.startswith("list"):
            return lambda *a, **k: list(self._stories)
        return lambda *a, **k: (dict(self._stories[0]) if self._stories else {})

STORY = {"id": "e49c3501", "title": "Add test", "body": "Add tests/test_added.py", "description": "Add tests/test_added.py", "acceptance_criteria": ["tests pass"], "status": "ready", "state": "ready", "target_repo": "sov-agent", "repo": "sov-agent", "labels": []}

class TestAuthorUnwrapAndRehearsal(unittest.TestCase):
    def test_unwrap_payload_answer_prose_fences_and_last_dict(self):
        envelope = {"id": "e49c3501", "state": "done", "answer": "I checked the repo.\nHere is the change:\n```json\n{\"files\": {\"tests/test_x.py\": \"x = 1\\n\"}, \"summary\": \"ok\"}\n```\n"}
        got = _unwrap_payload(envelope)
        self.assertEqual(got, {"files": {"tests/test_x.py": "x = 1\n"}, "summary": "ok"})
        prose = 'pre {"files": {"old.py": "1"}} mid {"edits": {"new.py": [{"old": "a", "new": "b"}]}} post'
        self.assertEqual(_unwrap_payload({"answer": prose}), {"edits": {"new.py": [{"old": "a", "new": "b"}]}})
        self.assertIn("Output ONLY the JSON object", build_author_prompt(dict(STORY), repo="sov-agent"))

    def test_rehearsal_commits_and_pushes_locally_without_write_token_or_side_effects(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src = root / "src"
            git("init", "-b", "main", str(src))
            (src / "a.py").write_text("x = 1\n")
            (src / "sov-program.toml").write_text('name = "sov-agent"\n')
            git("add", ".", cwd=src)
            git("commit", "-m", "init", cwd=src)
            mirror_root = root / "mirrors"
            mirror_root.mkdir()
            mirror = mirror_root / "sov-agent.git"
            git("clone", "--bare", str(src), str(mirror))
            refs = ["git", "--git-dir=" + str(mirror), "rev-parse", "--all"]
            before = subprocess.run(refs, check=True, capture_output=True, text=True).stdout
            ledger_path = root / "ledger.jsonl"
            marker = root / "bomb.txt"
            bomb_cmd = [sys.executable, "-c", "import pathlib;pathlib.Path(" + repr(str(marker)) + ").write_text('x')"]
            spy = SpyAgile([STORY])
            def fake_lane(*a, **k):
                return {"id": "a" * 32, "family": "openai", "answer": "Note 1\nNote 2\n```json\n{\"files\": {\"tests/test_added.py\": \"assert True\\n\"}, \"summary\": \"added\"}\n```"}
            pushed = {}
            real_run = subprocess.run
            def runner(cmd, *a, **k):
                result = real_run(cmd, *a, **k)
                parts = [str(p) for p in cmd] if isinstance(cmd, (list, tuple)) else [str(cmd)]
                if result.returncode == 0 and "push" in parts:
                    i = parts.index("push")
                    if i + 2 < len(parts) and parts[i + 2] == "HEAD:refs/heads/sovworks/e49c3501":
                        check = real_run(["git", "-C", parts[i + 1], "rev-parse", "refs/heads/sovworks/e49c3501"], check=True, capture_output=True, text=True)
                        pushed["sha"] = check.stdout.strip()
                return result
            params = inspect.signature(run_story_authoring).parameters
            key = next((n for n in ("runner", "git_runner", "run_fn", "subprocess_run", "command_runner") if n in params), None)
            extra = {key: runner} if key else {}
            with mock.patch.dict(os.environ, ENV), mock.patch.object(subprocess, "run", runner):
                res = run_story_authoring(dict(STORY), owner="sovereignworks", repo="sov-agent", agile_client=spy, mirror_root=mirror_root, ledger_path=ledger_path, author_token_cmd=bomb_cmd, author_call_fn=fake_lane, rehearsal=True, **extra)
            self.assertIs(res["ok"], True)
            self.assertIs(res["rehearsal"], True)
            self.assertEqual(res["action"], "rehearsed")
            self.assertIsNone(res["pr"])
            self.assertEqual(len(res["head_sha"]), 40)
            self.assertEqual(pushed.get("sha"), res["head_sha"])
            self.assertEqual(res["changed_paths"], ["tests/test_added.py"])
            self.assertEqual(spy.status_calls, [])
            self.assertFalse(ledger_path.exists())
            self.assertEqual(subprocess.run(refs, check=True, capture_output=True, text=True).stdout, before)
            self.assertFalse(marker.exists())

    def test_rehearsal_cli_validation_and_story_json_rejection(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            story_path = root / "story.json"
            story_path.write_text(json.dumps(STORY))
            mirror_root = root / "mirrors"
            mirror_root.mkdir()
            out = io.StringIO()
            with redirect_stdout(out):
                rc = main(["--dry-run", "--rehearsal"])
            self.assertEqual(rc, 1)
            self.assertEqual(json.loads(out.getvalue())["error_code"], "invalid_arguments")
            out = io.StringIO()
            with mock.patch.dict(os.environ, {"SOVWORKS_AGENT_TOKEN": "tok"}), mock.patch.object(author_job, "run_story_authoring") as no_authoring, mock.patch.object(author_job, "run_author_job") as no_job, redirect_stdout(out):
                rc = main(["--story-json", str(story_path), "--repos", "sov-agent", "--agile-url", "http://127.0.0.1:28780", "--agent-url", "http://127.0.0.1:18790", "--mirror-root", str(mirror_root)])
            self.assertEqual(rc, 1)
            self.assertEqual(json.loads(out.getvalue())["error_code"], "invalid_arguments")
            no_authoring.assert_not_called()
            no_job.assert_not_called()
            story_cap = {}
            def fake_story(*a, **k):
                story_cap.update(k)
                return {"ok": True, "rehearsal": True, "action": "rehearsed"}
            out = io.StringIO()
            with mock.patch.dict(os.environ, {"SOVWORKS_AGENT_TOKEN": "tok"}), mock.patch.object(author_job, "run_story_authoring", fake_story), redirect_stdout(out):
                rc = main(["--rehearsal", "--story-json", str(story_path), "--repos", "sov-agent", "--agent-url", "http://127.0.0.1:18790", "--mirror-root", str(mirror_root)])
            self.assertEqual(rc, 0)
            self.assertIs(json.loads(out.getvalue())["rehearsal"], True)
            self.assertIs(story_cap.get("rehearsal"), True)
            job_cap = {}
            def fake_job(*a, **k):
                job_cap.update(k)
                return {"ok": True, "rehearsal": True, "action": "rehearsed"}
            out = io.StringIO()
            with mock.patch.dict(os.environ, {"SOVWORKS_AGENT_TOKEN": "tok", "SOVWORKS_AGILE_TOKEN": "atok"}), mock.patch.object(author_job, "run_author_job", fake_job), redirect_stdout(out):
                rc = main(["--rehearsal", "--repos", "sov-agent", "--agile-url", "http://127.0.0.1:28780", "--agent-url", "http://127.0.0.1:18790", "--mirror-root", str(mirror_root)])
            self.assertEqual(rc, 0)
            self.assertIs(json.loads(out.getvalue())["rehearsal"], True)
            self.assertIs(job_cap.get("rehearsal"), True)
            captured = {}
            def fake_authoring(story, **kw):
                captured.update(kw)
                return {"ok": True, "rehearsal": True, "action": "rehearsed"}
            marker = root / "read-token.txt"
            failing = [sys.executable, "-c", "import pathlib,sys;pathlib.Path(" + repr(str(marker)) + ").write_text('x');sys.exit(9)"]
            with mock.patch.object(author_job, "run_story_authoring", fake_authoring), mock.patch.object(author_job, "pick_next_stories", return_value=[dict(STORY)]):
                res = run_author_job(owner="sovereignworks", repos=["sov-agent"], agile_client=SpyAgile([STORY]), mirror_root=str(root), ledger_path=root / "ledger.jsonl", author_token_cmd=failing, read_token_cmd=failing, author_call_fn=lambda *a, **k: {}, rehearsal=True)
            self.assertTrue(res["ok"])
            self.assertIs(captured.get("rehearsal"), True)
            self.assertFalse(marker.exists())

if __name__ == "__main__":
    unittest.main()
