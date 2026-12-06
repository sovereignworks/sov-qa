import contextlib
import io
import json
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from sov_qa import merge_watcher
from sov_qa.merge_job import MergeJobError, fetch_broker_attestation, fetch_broker_author_attestation, run_merge_job, verify_ci_green, verify_two_family_approves
from sov_qa.pr_picker import PRPickerError, fetch_open_prs_with_etag
from sov_qa.red_green_gate import run_red_green_gate
from sov_qa.review_job import ReviewJobError, publish_attested_review_checks
from sov_qa.test_gate import scan_tests

import tests.test_merge_watcher as mw
import tests.test_review_attestation_publisher as pub


def _field(obj, key, default=None):
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _ok_reason(result):
    if isinstance(result, (tuple, list)):
        ok = result[0] if len(result) > 0 else None
        reason = result[1] if len(result) > 1 else None
        return ok, reason
    return _field(result, "ok"), _field(result, "reason")


def _findings(result):
    raw = _field(result, "findings", [])
    if raw is None:
        return []
    return list(raw)


def _finding_kind(finding):
    if isinstance(finding, dict):
        return finding.get("kind") or finding.get("type") or finding.get("rule") or finding.get("code")
    return getattr(finding, "kind", None) or getattr(finding, "type", None) or getattr(finding, "rule", None) or getattr(finding, "code", None)


def _finding_blocking(finding):
    if isinstance(finding, dict):
        sev = finding.get("severity") or finding.get("level")
        if sev is not None:
            return str(sev).lower() in ("blocking", "block", "error", "critical")
        return bool(finding.get("blocking", False))
    sev = getattr(finding, "severity", None) or getattr(finding, "level", None)
    if sev is not None:
        return str(sev).lower() in ("blocking", "block", "error", "critical")
    return bool(getattr(finding, "blocking", False))


def _publish(github, broker, author_call_id=None):
    return publish_attested_review_checks(
        owner=pub.OWNER, repo=pub.REPO, pr=pub.PR_NUMBER, head_sha=pub.HEAD_SHA,
        review_call_ids=[pub.REVIEW_META, pub.REVIEW_GOOGLE],
        read_token=pub.READ_TOKEN, review_app_token=pub.REVIEW_TOKEN,
        sov_agent_token=pub.AGENT_TOKEN, agent_url=pub.AGENT_URL,
        opener=github, agent_opener=broker, author_call_id=author_call_id,
    )


def _reconcile_result_and_state(result, state_path):
    state = None
    payload = result
    if isinstance(result, (tuple, list)):
        if len(result) >= 1:
            payload = result[0]
        if len(result) >= 2 and isinstance(result[1], dict):
            state = result[1]
    if state is None:
        state_file = Path(state_path)
        state = json.loads(state_file.read_text(encoding="utf-8")) if state_file.exists() else {}
    if not isinstance(payload, dict):
        payload = {"ok": _field(payload, "ok"), "merged": _field(payload, "merged", []), "would_merge": _field(payload, "would_merge", []), "blocked": _field(payload, "blocked", []), "candidates_found": _field(payload, "candidates_found", 0), "not_modified": _field(payload, "not_modified", 0)}
    return payload, state


def _sent_if_none_match(opener):
    sent = []
    for req in getattr(opener, "requests", []) or []:
        headers = {}
        if isinstance(req, dict):
            headers = req.get("headers") or req.get("header") or {}
        else:
            headers = getattr(req, "headers", {}) or {}
        if isinstance(headers, dict):
            for k, v in headers.items():
                if str(k).lower() == "if-none-match":
                    sent.append(v)
    return sent


def _run_main(argv):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        out = merge_watcher.main(argv)
    if isinstance(out, (tuple, list)) and len(out) == 2:
        return out[0], out[1]
    if isinstance(out, dict):
        return 0, out
    text = buf.getvalue().strip()
    payload = {}
    if text:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            payload = parsed
    if isinstance(out, int):
        return out, payload
    return 0, payload


def _git(repo, *args):
    subprocess.run(["git", "-C", str(repo)] + list(args), check=True, capture_output=True, text=True)


def _git_commit(repo, message):
    _git(repo, "add", "-A")
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=Test", "-c", "user.email=tester", "commit", "-m", message], check=True, capture_output=True, text=True)


class TestPublisherBindings(unittest.TestCase):
    def test_head_sha_binding_refused_in_attestation_and_call_row(self):
        broker = pub.make_broker()
        github = pub.make_github()
        _publish(github, broker)
        self.assertEqual(len(github.posts), 2)
        bad_values = ["missing", None, "", pub.OTHER_SHA]
        for collection in ("attestations", "calls"):
            for bad in bad_values:
                with self.subTest(collection=collection, bad=bad):
                    broker = pub.make_broker()
                    github = pub.make_github()
                    store = getattr(broker, collection)
                    entry = store[pub.REVIEW_META]
                    if bad == "missing":
                        if isinstance(entry, dict):
                            entry.pop("head_sha", None)
                        elif hasattr(entry, "head_sha"):
                            delattr(entry, "head_sha")
                    else:
                        if isinstance(entry, dict):
                            entry["head_sha"] = bad
                        else:
                            object.__setattr__(entry, "head_sha", bad)
                    with self.assertRaises(ReviewJobError) as cm:
                        _publish(github, broker)
                    self.assertEqual(cm.exception.code, "head_sha_mismatch")
                    self.assertEqual(github.posts, [])

    def test_strict_author_binding_even_with_explicit_author_call_id(self):
        mutations = [
            ("caller", "sovworks-run"),
            ("target_branch", "other/branch"),
            ("finished_at", 1767225900.0),
        ]
        for key, value in mutations:
            with self.subTest(key=key):
                broker = pub.make_broker()
                github = pub.make_github()
                entry = broker.attestations[pub.AUTHOR_CALL_ID]
                if isinstance(entry, dict):
                    entry[key] = value
                else:
                    object.__setattr__(entry, key, value)
                with self.assertRaises(ReviewJobError) as cm:
                    _publish(github, broker, author_call_id=pub.AUTHOR_CALL_ID)
                self.assertEqual(cm.exception.code, "author_attestation_failed")
                self.assertEqual(github.posts, [])

    def test_explicit_author_call_id_cannot_override_head_commit_trailer(self):
        broker = pub.make_broker()
        github = pub.make_github()
        call_a = pub.AUTHOR_CALL_ID
        call_b = "b" * 32
        self.assertNotEqual(call_a, call_b)
        entry_a = broker.attestations[call_a]
        self.assertNotEqual(entry_a["family"], "xai")
        entry_b = dict(entry_a)
        entry_b.update(
            id=call_b,
            call_id=call_b,
            family="xai",
            finished_at=float(entry_a["finished_at"]) - 60.0,
        )
        self.assertEqual(entry_b["caller"], "sovworks-author")
        self.assertEqual(entry_b["target_branch"], entry_a["target_branch"])
        broker.attestations[call_b] = entry_b
        github.commit_payload["commit"]["message"] = (
            "Implement change\n\nSov-Author-Call-Id: " + call_b
        )

        with self.assertRaises(ReviewJobError) as cm:
            _publish(github, broker, author_call_id=call_a)
        self.assertEqual(cm.exception.code, "ambiguous_author_call_id")
        self.assertEqual(github.posts, [])

        result = _publish(github, broker, author_call_id=call_b)
        self.assertEqual(result["author_family"], "xai")

    def test_missing_head_commit_trailer_rejects_explicit_and_pr_body_author_call_id(self):
        call_a = pub.AUTHOR_CALL_ID
        no_trailer_message = "Implement change\n\nNo author trailer in this commit."
        pr_body_trailer = "Summary of change\n\nSov-Author-Call-Id: " + call_a
        scenarios = (
            ("explicit_author_call_id", False, call_a),
            ("pr_body_trailer", True, None),
            ("explicit_and_pr_body_trailer", True, call_a),
        )
        for label, set_pr_body, explicit in scenarios:
            with self.subTest(source=label):
                broker = pub.make_broker()
                github = pub.make_github()
                self.assertIn(call_a, broker.attestations)
                github.commit_payload["commit"]["message"] = no_trailer_message
                if set_pr_body:
                    github.pr_payload["body"] = pr_body_trailer
                with self.assertRaises(ReviewJobError) as cm:
                    _publish(github, broker, author_call_id=explicit)
                self.assertEqual(cm.exception.code, "author_call_id_missing")
                self.assertEqual(github.posts, [])

    def test_quoted_body_author_call_id_without_trailer_block_rejected(self):
        call_a = pub.AUTHOR_CALL_ID
        quoted_message = "Fix issue\n\nExample:\n  Sov-Author-Call-Id: " + call_a + "\n\nMore prose follows.\n"
        pr_body_trailer = "Summary of change\n\nSov-Author-Call-Id: " + call_a
        scenarios = (
            ("commit_only", False, None),
            ("explicit_author_call_id", False, call_a),
            ("pr_body_trailer", True, None),
        )
        for label, set_pr_body, explicit in scenarios:
            with self.subTest(source=label):
                broker = pub.make_broker()
                github = pub.make_github()
                self.assertIn(call_a, broker.attestations)
                github.commit_payload["commit"]["message"] = quoted_message
                self.assertIn("  Sov-Author-Call-Id: " + call_a + "\n", github.commit_payload["commit"]["message"])
                if set_pr_body:
                    github.pr_payload["body"] = pr_body_trailer
                with self.assertRaises(ReviewJobError) as cm:
                    _publish(github, broker, author_call_id=explicit)
                self.assertEqual(cm.exception.code, "author_call_id_missing")
                self.assertEqual(github.posts, [])

    def test_folded_trailer_in_final_paragraph_accepted_and_malformed_folds_rejected(self):
        call_a = pub.AUTHOR_CALL_ID
        accepted_message = "Fix issue\n\nExplain the change.\n\nSov-Author-Call-Id: " + call_a + "\nNotes: first line\n  folded continuation\n"
        broker = pub.make_broker()
        github = pub.make_github()
        self.assertIn(call_a, broker.attestations)
        github.commit_payload["commit"]["message"] = accepted_message
        self.assertTrue(github.commit_payload["commit"]["message"].endswith("\nNotes: first line\n  folded continuation\n"))
        _publish(github, broker, author_call_id=None)
        self.assertEqual(len(github.posts), 2)

        rejected = (
            ("indented_first_line_without_trailer", "Fix issue\n\n  indented opener\nSov-Author-Call-Id: " + call_a + "\n", "author_call_id_missing"),
            ("fold_onto_author_call_id", "Fix issue\n\nSov-Author-Call-Id: " + call_a + "\n  extra folded text\n", "invalid_author_call_id"),
        )
        for label, message, expected_code in rejected:
            with self.subTest(shape=label):
                broker = pub.make_broker()
                github = pub.make_github()
                self.assertIn(call_a, broker.attestations)
                github.commit_payload["commit"]["message"] = message
                with self.assertRaises(ReviewJobError) as cm:
                    _publish(github, broker, author_call_id=None)
                self.assertEqual(cm.exception.code, expected_code)
                self.assertEqual(github.posts, [])

    def test_unspaced_trailer_and_empty_value_with_continuation_line_accepted(self):
        call_a = pub.AUTHOR_CALL_ID
        accepted = (
            ("no_space_after_colon", "Fix issue\n\nExplain the change.\n\nSov-Author-Call-Id:" + call_a + "\n"),
            ("value_on_continuation_line", "Fix issue\n\nExplain the change.\n\nSov-Author-Call-Id:\n  " + call_a + "\n"),
        )
        for label, message in accepted:
            with self.subTest(shape=label):
                broker = pub.make_broker()
                github = pub.make_github()
                self.assertIn(call_a, broker.attestations)
                github.commit_payload["commit"]["message"] = message
                self.assertEqual(github.commit_payload["commit"]["message"], message)
                _publish(github, broker, author_call_id=None)
                self.assertEqual(len(github.posts), 2)

    def test_review_shaped_or_mismatched_author_attestation_rejected(self):
        mutations = (
            ("review_tier_top", {"review_tier": "top"}),
            ("verdict_approve", {"verdict": "APPROVE"}),
            ("review_lane_key", {"lane_key": "review/top"}),
            ("mismatched_id", {"id": "call-not-the-author"}),
            ("mismatched_call_id", {"call_id": "call-not-the-author"}),
        )
        for label, overrides in mutations:
            with self.subTest(shape=label):
                broker = pub.make_broker()
                github = pub.make_github()
                author = broker.attestations[pub.AUTHOR_CALL_ID]
                self.assertEqual(author["caller"], "sovworks-author")
                self.assertEqual(author["lane_key"], "author/openai")
                self.assertNotIn("review_tier", author)
                self.assertNotIn("verdict", author)
                author.update(overrides)
                with self.assertRaises(ReviewJobError) as ctx:
                    _publish(github, broker, author_call_id=pub.AUTHOR_CALL_ID)
                self.assertEqual(ctx.exception.args[0], "author_attestation_failed")
                self.assertEqual(github.posts, [])

    def test_commit_trailer_parsing_matches_git_interpret_trailers(self):
        import os
        import subprocess
        import tempfile

        # Isolate from inherited GIT_* env (e.g. GIT_CONFIG_COUNT), developer/system git config,
        # and checkout-local .git/config so local `trailer.*` settings cannot skew parsing.
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env["GIT_CONFIG_NOSYSTEM"] = "1"
        env["GIT_CONFIG_GLOBAL"] = os.devnull
        env["GIT_DIR"] = os.devnull
        git_cwd = os.path.sep

        def git_trailers(message):
            proc = subprocess.run(
                ["git", "interpret-trailers", "--parse"],
                input=message, capture_output=True, text=True, check=True, env=env, cwd=git_cwd,
            )
            return proc.stdout

        # Checkout-local `trailer.separators = "="` must not leak into parsing even when TMPDIR /
        # tempfile.gettempdir() point INSIDE a real Git repository. The patches stay active for the
        # rest of this test so every `_publish` vs `git_trailers` comparison below runs there too.
        import shutil
        from pathlib import Path
        from unittest import mock

        with self.subTest("tmpdir_inside_repo_with_local_trailer_separators"):
            cfg_root = tempfile.mkdtemp()
            self.addCleanup(shutil.rmtree, cfg_root, True)
            cfg_repo = Path(cfg_root) / "cfg_repo"
            cfg_repo.mkdir()
            ctrl_env = {k: v for k, v in env.items() if k != "GIT_DIR"}
            subprocess.run(
                ["git", "init", "-q"],
                cwd=str(cfg_repo), env=ctrl_env, check=True, capture_output=True, text=True,
            )
            subprocess.run(
                ["git", "config", "trailer.separators", "="],
                cwd=str(cfg_repo), env=ctrl_env, check=True, capture_output=True, text=True,
            )
            std_trailer = "Sov-Author-Call-Id: " + pub.AUTHOR_CALL_ID + "\n"
            std_msg = "Fix\n\n" + std_trailer

            # Control: WITHOUT GIT_DIR=os.devnull, repo discovery picks up the local config and
            # the standard colon trailer is no longer recognised at all.
            control = subprocess.run(
                ["git", "interpret-trailers", "--parse"],
                input=std_msg, capture_output=True, text=True, check=True,
                env=ctrl_env, cwd=str(cfg_repo),
            )
            self.assertEqual(
                control.stdout, "",
                "repo-local trailer.separators='=' should break colon trailers when discovery is enabled",
            )

            for patcher in (
                mock.patch.dict(os.environ, {"TMPDIR": str(cfg_repo)}),
                mock.patch.object(tempfile, "tempdir", str(cfg_repo)),
                mock.patch.object(tempfile, "gettempdir", return_value=str(cfg_repo)),
            ):
                patcher.start()
                self.addCleanup(patcher.stop)
            self.assertEqual(tempfile.gettempdir(), str(cfg_repo))
            self.assertEqual(os.environ["TMPDIR"], str(cfg_repo))

            # Oracle (GIT_DIR=os.devnull, cwd=/) ignores the checkout-local separators.
            self.assertEqual(git_trailers(std_msg), std_trailer)

        # (a) trailer after Git's `---` divider: Git sees no trailer; publisher must not either.
        after_divider = "Fix\n\n---\n\nSov-Author-Call-Id: " + pub.AUTHOR_CALL_ID + "\n"
        self.assertEqual(git_trailers(after_divider), "")
        broker = pub.make_broker()
        github = pub.make_github()
        github.commit_payload["commit"]["message"] = after_divider
        with self.assertRaises(ReviewJobError) as ctx:
            _publish(github, broker, author_call_id=None)
        self.assertEqual(ctx.exception.args[0], "author_call_id_missing")
        self.assertEqual(github.posts, [])

        # (b) whitespace before the colon: Git accepts it as a trailer; publisher must too.
        space_before_colon = "Fix\n\nSov-Author-Call-Id : " + pub.AUTHOR_CALL_ID + "\n"
        parsed = git_trailers(space_before_colon).splitlines()
        self.assertEqual(len(parsed), 1)
        key, _, value = parsed[0].partition(":")
        self.assertEqual(key.strip(), "Sov-Author-Call-Id")
        self.assertEqual(value.strip(), pub.AUTHOR_CALL_ID)
        broker = pub.make_broker()
        github = pub.make_github()
        github.commit_payload["commit"]["message"] = space_before_colon
        _publish(github, broker, author_call_id=None)
        self.assertEqual(len(github.posts), 2)

        # (c) `--- patch follows` divider before the trailer: Git sees no trailer; publisher must not either.
        patch_divider = "Fix\n\n--- patch follows\n\nSov-Author-Call-Id: " + pub.AUTHOR_CALL_ID + "\n"
        self.assertEqual(git_trailers(patch_divider), "")
        broker = pub.make_broker()
        github = pub.make_github()
        github.commit_payload["commit"]["message"] = patch_divider
        with self.assertRaises(ReviewJobError) as ctx:
            _publish(github, broker, author_call_id=None)
        self.assertEqual(ctx.exception.args[0], "author_call_id_missing")
        self.assertEqual(github.posts, [])

        # (d) valid trailer followed by a `# trailing comment` line: Git keeps the trailer; publisher must too.
        trailing_comment = "Fix\n\nSov-Author-Call-Id: " + pub.AUTHOR_CALL_ID + "\n# trailing comment\n"
        self.assertEqual(git_trailers(trailing_comment).splitlines(), ["Sov-Author-Call-Id: " + pub.AUTHOR_CALL_ID])
        broker = pub.make_broker()
        github = pub.make_github()
        github.commit_payload["commit"]["message"] = trailing_comment
        _publish(github, broker, author_call_id=None)
        self.assertEqual(len(github.posts), 2)

        def git_trailers_unfold(message):
            proc = subprocess.run(
                ["git", "interpret-trailers", "--parse", "--unfold"],
                input=message, capture_output=True, text=True, check=True, env=env, cwd=git_cwd,
            )
            return proc.stdout

        # (e) fake scissors `# -- >8 --` followed by later prose: Git sees no trailer; publisher must not either.
        fake_scissors = "Fix\n\nSov-Author-Call-Id: " + pub.AUTHOR_CALL_ID + "\n# -- >8 --\n\nLater prose\n"
        self.assertEqual(git_trailers_unfold(fake_scissors), "")
        broker = pub.make_broker()
        github = pub.make_github()
        github.commit_payload["commit"]["message"] = fake_scissors
        with self.assertRaises(ReviewJobError) as ctx:
            _publish(github, broker, author_call_id=None)
        self.assertEqual(ctx.exception.args[0], "author_call_id_missing")
        self.assertEqual(github.posts, [])

        # (f) mixed final paragraph (Signed-off-by + Sov trailer + one prose line): Git accepts it; publisher must too.
        mixed_paragraph = "Fix\n\nSigned-off-by: Dev\nSov-Author-Call-Id: " + pub.AUTHOR_CALL_ID + "\nOne prose line\n"
        self.assertEqual(
            git_trailers_unfold(mixed_paragraph).splitlines(),
            ["Signed-off-by: Dev", "Sov-Author-Call-Id: " + pub.AUTHOR_CALL_ID],
        )
        broker = pub.make_broker()
        github = pub.make_github()
        github.commit_payload["commit"]["message"] = mixed_paragraph
        _publish(github, broker, author_call_id=None)
        self.assertEqual(len(github.posts), 2)

    def test_author_call_id_with_bare_carriage_return_rejected_before_posting(self):
        cases = (
            ("cr_then_extra", "Fix\n\nSov-Author-Call-Id: " + pub.AUTHOR_CALL_ID + "\rextra\n"),
            ("cr_space_extra", "Fix\n\nSov-Author-Call-Id: " + pub.AUTHOR_CALL_ID + "\r x\n"),
        )
        for label, message in cases:
            with self.subTest(case=label):
                broker = pub.make_broker()
                github = pub.make_github()
                github.commit_payload["commit"]["message"] = message
                with self.assertRaises(ReviewJobError) as ctx:
                    _publish(github, broker, author_call_id=None)
                self.assertEqual(ctx.exception.args[0], "invalid_author_call_id")
                self.assertEqual(github.posts, [])

    def test_author_call_id_with_crlf_line_endings_still_publishes(self):
        crlf_message = "Fix\r\n\r\nSov-Author-Call-Id: " + pub.AUTHOR_CALL_ID + "\r\n"
        broker = pub.make_broker()
        github = pub.make_github()
        github.commit_payload["commit"]["message"] = crlf_message
        _publish(github, broker, author_call_id=None)
        self.assertEqual(len(github.posts), 2)

    def test_author_call_id_with_unicode_line_separator_rejected_before_posting(self):
        cases = (
            ("separator_then_extra", "Fix\n\nSov-Author-Call-Id: " + pub.AUTHOR_CALL_ID + "\u2028extra\n"),
            ("trailing_separator", "Fix\n\nSov-Author-Call-Id: " + pub.AUTHOR_CALL_ID + "\u2028"),
        )
        for label, message in cases:
            with self.subTest(case=label):
                broker = pub.make_broker()
                github = pub.make_github()
                github.commit_payload["commit"]["message"] = message
                with self.assertRaises(ReviewJobError) as ctx:
                    _publish(github, broker, author_call_id=None)
                self.assertEqual(ctx.exception.args[0], "invalid_author_call_id")
                self.assertEqual(github.posts, [])

    def _author_attestation_record(self, broker):
        containers = [broker] if isinstance(broker, dict) else list(vars(broker).values())
        for container in containers:
            if isinstance(container, dict) and isinstance(container.get(pub.AUTHOR_CALL_ID), dict):
                return container[pub.AUTHOR_CALL_ID]
        self.fail("author attestation record for pub.AUTHOR_CALL_ID not found on fake broker")

    def test_author_attestation_head_sha_missing_or_mismatched_rejected_before_posting(self):
        broker = pub.make_broker()
        github = pub.make_github()
        self.assertIn("head_sha", self._author_attestation_record(broker))
        _publish(github, broker, author_call_id=None)
        self.assertEqual(len(github.posts), 2)
        _absent = object()
        cases = (
            ("absent", _absent),
            ("none", None),
            ("empty", ""),
            ("zeros", "0" * 40),
        )
        for label, value in cases:
            with self.subTest(head_sha=label):
                broker = pub.make_broker()
                github = pub.make_github()
                record = self._author_attestation_record(broker)
                if value is _absent:
                    del record["head_sha"]
                    self.assertNotIn("head_sha", record)
                else:
                    record["head_sha"] = value
                    self.assertEqual(record["head_sha"], value)
                with self.assertRaises(ReviewJobError) as ctx:
                    _publish(github, broker, author_call_id=None)
                self.assertEqual(ctx.exception.args[0], "author_attestation_failed")
                self.assertNotEqual(ctx.exception.args[0], "head_sha_mismatch")
                self.assertEqual(github.posts, [])

    def test_missing_or_non_string_commit_message_rejected_before_posting(self):
        _absent = object()
        cases = (
            ("missing", _absent),
            ("none", None),
            ("int", 123),
            ("list", ["msg"]),
        )
        for label, value in cases:
            with self.subTest(message=label):
                broker = pub.make_broker()
                github = pub.make_github()
                if value is _absent:
                    del github.commit_payload["commit"]["message"]
                    self.assertNotIn("message", github.commit_payload["commit"])
                else:
                    github.commit_payload["commit"]["message"] = value
                    self.assertIs(github.commit_payload["commit"]["message"], value)
                with self.assertRaises(ReviewJobError) as ctx:
                    _publish(github, broker, author_call_id=None)
                self.assertEqual(ctx.exception.args[0], "author_attestation_failed")
                self.assertEqual(github.posts, [])

    def test_bare_author_target_repo_rejected_by_publisher_and_direct_merge(self):
        self.assertEqual(pub.REPO, "sov-qa")
        self.assertEqual(pub.OWNER, "sovereignworks")
        full_repo = f"{pub.OWNER}/{pub.REPO}"
        self.assertEqual(full_repo, "sovereignworks/sov-qa")

        # Publisher: a bare repo name in the author attestation must fail closed before posting.
        broker = pub.make_broker()
        github = pub.make_github()
        self._author_attestation_record(broker)["target_repo"] = "sov-qa"
        with self.assertRaises(ReviewJobError) as ctx:
            _publish(github, broker, author_call_id=None)
        self.assertEqual(ctx.exception.args[0], "author_attestation_failed")
        self.assertEqual(github.posts, [])

        # Direct merge: the same bare repo name must be rejected by verify_two_family_approves.
        broker = pub.make_broker()
        author = dict(self._author_attestation_record(broker))
        author_fam = author["family"]
        reviewer_families = [
            f for f in ("openai", "anthropic", "meta", "google") if f != author_fam
        ][:2]
        self.assertEqual(len(reviewer_families), 2)
        self.assertEqual(len(set(reviewer_families)), 2)
        head_commit_ts = float(author["finished_at"]) + 60.0

        reviews = []
        review_records = {}
        for idx, fam in enumerate(reviewer_families):
            cid = ("1" * 32, "2" * 32)[idx]
            reviews.append(
                {"call_id": cid, "family": fam, "author_family": author_fam, "verdict": "APPROVE", "head_sha": pub.HEAD_SHA}
            )
            review_records[cid] = {
                "ok": True,
                "state": "done",
                "review_tier": "top",
                "target_repo": full_repo,
                "head_sha": pub.HEAD_SHA,
                "verdict": "APPROVE",
                "family": fam,
                "call_id": cid,
            }

        def review_fetch(*args, **kwargs):
            cid = kwargs.get("call_id")
            if cid is None:
                cid = next((a for a in args if isinstance(a, str) and a in review_records), None)
            return dict(review_records[cid])

        def run_merge_check(author_target_repo):
            author_cid = "3" * 32
            fetched = dict(
                author,
                id=author_cid,
                call_id=author_cid,
                target_repo=author_target_repo,
            )
            return verify_two_family_approves(
                reviews,
                target_repo=full_repo,
                head_sha=pub.HEAD_SHA,
                author_call_id=author_cid,
                expected_branch=author["target_branch"],
                head_commit_ts=head_commit_ts,
                broker_fetch_fn=review_fetch,
                author_broker_fetch_fn=lambda *_args, **_kwargs: dict(fetched),
            )

        res = run_merge_check("sov-qa")
        self.assertIs(res["ok"], False)
        self.assertEqual(res["reason"], "invalid_attestation")

        control = run_merge_check(full_repo)
        self.assertIs(control["ok"], True)
        self.assertEqual(control["reason"], "two_family_approves")

    def test_space_separated_commit_timestamp_rejected_by_both_publisher_and_merge_job(self):
        bad_ts = "2026-01-01 00:05:00+00:00"

        broker = pub.make_broker()
        github = pub.make_github()
        github.commit_payload["commit"]["committer"]["date"] = bad_ts
        with self.assertRaises(ReviewJobError) as ctx:
            _publish(github, broker, author_call_id=None)
        self.assertEqual(ctx.exception.args[0], "author_attestation_failed")
        self.assertEqual(github.posts, [])

        def run_job(committer_date):
            pr = mw.make_pr(files_changed=1)
            opener = mw.FakeGitHubOpener(
                prs=[pr],
                details={mw.PR: pr},
                files={mw.PR: ["src/app.py"]},
                check_runs={mw.HEAD_SHA: mw.approval_runs()},
                commits={
                    mw.HEAD_SHA: {
                        "sha": mw.HEAD_SHA,
                        "commit": {
                            "message": "Fix\n\nSov-Author-Call-Id: " + mw.CALL_AUTHOR,
                            "committer": {"date": committer_date},
                        },
                    }
                },
            )
            runner = mw.FakeMergeRunner()
            policy = {
                "allowed_repos": [mw.FULL_REPO],
                "protected_paths": [".github/", ".sov-qa/", "packs/"],
                "standing_rules": [],
                "required_checks": ["ci"],
            }
            approvals = [
                {
                    "call_id": mw.CALL_META,
                    "verdict": "APPROVE",
                    "head_sha": mw.HEAD_SHA,
                    "family": "meta",
                    "author_family": "anthropic",
                },
                {
                    "call_id": mw.CALL_GOOGLE,
                    "verdict": "APPROVE",
                    "head_sha": mw.HEAD_SHA,
                    "family": "google",
                    "author_family": "anthropic",
                },
            ]
            res = run_merge_job(
                owner=mw.OWNER,
                repo=mw.REPO,
                pr=mw.PR,
                head_sha=mw.HEAD_SHA,
                policy=policy,
                approvals=approvals,
                github_token=mw.TOKEN,
                broker_fetch_fn=mw.FakeBrokerFetcher(mw.broker_records()),
                author_broker_fetch_fn=mw.FakeBrokerFetcher(mw.author_broker_records()),
                opener=opener,
                merge_runner=runner,
                now=mw.NOW,
            )
            return res, runner

        res, runner = run_job(bad_ts)
        self.assertIs(res.get("merged"), False)
        self.assertEqual(res.get("blocked_reason"), "invalid_attestation")
        self.assertEqual(runner.calls, [])

        ok_res, ok_runner = run_job("2026-01-01T00:05:00Z")
        self.assertIs(ok_res.get("merged"), True)
        self.assertEqual(len(ok_runner.calls), 1)

    def test_non_hex_author_call_id_accepted_by_both_publisher_and_merge_job(self):
        author_id = "call-author-123"

        broker = pub.make_broker()
        github = pub.make_github()
        broker.attestations[author_id] = dict(
            broker.attestations.pop(pub.AUTHOR_CALL_ID), id=author_id, call_id=author_id
        )
        github.commit_payload["commit"]["message"] = "Fix\n\nSov-Author-Call-Id: " + author_id + "\n"
        _publish(github, broker, author_call_id=None)
        self.assertEqual(len(github.posts), 2)

        pr = mw.make_pr(files_changed=1)
        opener = mw.FakeGitHubOpener(
            prs=[pr],
            details={mw.PR: pr},
            files={mw.PR: ["src/app.py"]},
            check_runs={mw.HEAD_SHA: mw.approval_runs()},
            commits={
                mw.HEAD_SHA: {
                    "sha": mw.HEAD_SHA,
                    "commit": {
                        "message": "Fix\n\nSov-Author-Call-Id: " + author_id,
                        "committer": {"date": "2026-01-01T00:05:00Z"},
                    },
                }
            },
        )
        author_recs = {
            author_id: dict(
                mw.author_broker_records()[mw.CALL_AUTHOR], id=author_id, call_id=author_id
            )
        }
        runner = mw.FakeMergeRunner()
        policy = {
            "allowed_repos": [mw.FULL_REPO],
            "protected_paths": [".github/", ".sov-qa/", "packs/"],
            "standing_rules": [],
            "required_checks": ["ci"],
        }
        approvals = [
            {
                "call_id": mw.CALL_META,
                "verdict": "APPROVE",
                "head_sha": mw.HEAD_SHA,
                "family": "meta",
                "author_family": "anthropic",
            },
            {
                "call_id": mw.CALL_GOOGLE,
                "verdict": "APPROVE",
                "head_sha": mw.HEAD_SHA,
                "family": "google",
                "author_family": "anthropic",
            },
        ]
        res = run_merge_job(
            owner=mw.OWNER,
            repo=mw.REPO,
            pr=mw.PR,
            head_sha=mw.HEAD_SHA,
            policy=policy,
            approvals=approvals,
            github_token=mw.TOKEN,
            broker_fetch_fn=mw.FakeBrokerFetcher(mw.broker_records()),
            author_broker_fetch_fn=mw.FakeBrokerFetcher(author_recs),
            opener=opener,
            merge_runner=runner,
            now=mw.NOW,
        )
        self.assertIs(res.get("merged"), True)
        self.assertEqual(len(runner.calls), 1)

    def test_single_family_pr_snapshot_change_after_files_rejected(self):
        import copy
        import importlib
        from urllib.parse import urlsplit

        mod = importlib.import_module("sov_qa.review_attestation_publisher")
        fn = mod.publish_attested_review_checks
        err_cls = getattr(mod, "ReviewJobError", None) or getattr(importlib.import_module("sov_qa.review_job"), "ReviewJobError")

        def _run(mutate_second_pull):
            github = pub.make_github()
            broker = pub.make_broker(target_repo=f"{pub.OWNER}/widgets")
            state = {"pulls": 0}
            original_open = github.open
            pull_suffix = f"/pulls/{pub.PR_NUMBER}"

            def _open(req, *args, **kwargs):
                url = req.full_url if hasattr(req, "full_url") else str(req)
                method = req.get_method() if hasattr(req, "get_method") else "GET"
                path = urlsplit(url).path.rstrip("/")
                if method == "GET" and path.endswith(pull_suffix):
                    state["pulls"] += 1
                    if mutate_second_pull and state["pulls"] == 2:
                        payload = copy.deepcopy(github.pr_payload)
                        payload.setdefault("base", {})["sha"] = "0" * 40
                        return _JsonResp(payload)
                return original_open(req, *args, **kwargs)

            github.open = _open

            def _call():
                return fn(
                    owner=pub.OWNER,
                    repo="widgets",
                    pr=pub.PR_NUMBER,
                    head_sha=pub.HEAD_SHA,
                    review_call_ids=[pub.REVIEW_META],
                    read_token=pub.READ_TOKEN,
                    review_app_token=pub.REVIEW_TOKEN,
                    sov_agent_token=pub.AGENT_TOKEN,
                    agent_url=pub.AGENT_URL,
                    opener=github,
                    agent_opener=broker,
                    require_two_families=False,
                )

            return github, state, _call

        with self.subTest("unchanged_snapshot_positive_control"):
            github, state, call = _run(False)
            call()
            self.assertGreaterEqual(state["pulls"], 2, state)
            self.assertEqual(len(github.posts), 1, github.posts)
        with self.subTest("base_sha_changed_after_files_rejected"):
            github, state, call = _run(True)
            with self.assertRaises(err_cls) as ctx:
                call()
            self.assertIn("pr_snapshot_changed", str(ctx.exception))
            self.assertGreaterEqual(state["pulls"], 2, state)
            self.assertEqual(github.posts, [])


class _JsonResp:
    def __init__(self, payload, status=200, headers=None):
        import json

        self._body = json.dumps(payload).encode("utf-8")
        self.status = status
        self.code = status
        self.headers = headers if headers is not None else {}

    def read(self, *args):
        return self._body

    def getcode(self):
        return self.status

    def getheader(self, name, default=None):
        return self.headers.get(name, default) if isinstance(self.headers, dict) else default

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _load_json_resp(resp):
    import json

    raw = resp.read()
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8")
    return json.loads(raw)


class _BrokerHandler(BaseHTTPRequestHandler):
    seen = []
    mode = "ok"
    fault_modes = {}
    requests_seen = []
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        return

    def _send_json(self, code, obj):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        type(self).seen.append(self.path)
        type(self).requests_seen.append(self.path)
        path = self.path
        fault_parts = [p for p in path.split('?', 1)[0].split('/') if p]
        if len(fault_parts) >= 4 and fault_parts[0] == 'v1' and fault_parts[1] == 'calls' and fault_parts[3] == 'attestation':
            fault = type(self).fault_modes.get(fault_parts[2])
            if fault == '500':
                self._send_json(500, {'ok': False, 'error': 'boom'})
                return
            if fault == 'list':
                self._send_json(200, ['not-a-dict'])
                return
        if type(self).mode == "500":
            if path.endswith("/attestation"):
                self._send_json(500, {"ok": False, "error": "boom"})
                return
        if type(self).mode == "list":
            if path.endswith("/attestation"):
                self._send_json(200, ["not-a-dict"])
                return
        parts = [p for p in path.split("/") if p]
        cid = None
        is_att = False
        if len(parts) >= 3 and parts[0] == "v1" and parts[1] == "calls":
            cid = parts[2]
            is_att = len(parts) >= 4 and parts[3] == "attestation"
        if cid is None:
            self._send_json(404, {"ok": False})
            return
        if is_att and cid == "3" * 32:
            author_row = {"ok": True, "id": cid, "call_id": cid, "state": "done", "caller": "sovworks-author", "target_repo": mw.FULL_REPO, "target_branch": "feature", "head_sha": mw.HEAD_SHA, "family": "anthropic", "finished_at": 1767225600.0}
            author_mode = type(self).mode
            if author_mode == "author_missing_finished_at":
                author_row.pop("finished_at", None)
            elif author_mode == "author_late_finished_at":
                author_row["finished_at"] = 1767226200.0
            elif author_mode == "author_bare_repo":
                author_row["target_repo"] = mw.REPO
            elif author_mode == "author_wrong_sha":
                author_row["head_sha"] = "0" * 40
            self._send_json(200, author_row)
            return
        family = "meta" if cid == mw.CALL_META else "google"
        if is_att:
            self._send_json(200, {"ok": True, "id": cid, "state": "done", "review_tier": "top", "target_repo": mw.FULL_REPO, "head_sha": mw.HEAD_SHA, "family": family})
            return
        row = {"id": cid, "state": "done", "head_sha": mw.HEAD_SHA, "answer": "VERDICT: APPROVE\n\nLooks good."}
        mode_now = type(self).mode
        if mode_now == "missing_id":
            row.pop("id", None)
        elif mode_now == "wrong_id":
            row["id"] = "deadbeef" * 4
        elif mode_now == "malformed_verdict":
            row["answer"] = "VERDICT: APPROVE WITH CAVEATS"
        elif mode_now == "contradictory_verdict":
            row["answer"] = "VERDICT: APPROVE\nVERDICT: REQUEST_CHANGES"
        elif mode_now == "structured_without_answer":
            row["verdict"] = "APPROVE"
            row.pop("answer", None)
        elif mode_now == "noncanonical_verdict":
            row["answer"] = "VERDICT: approve"
        elif mode_now == "case_only_id":
            row["id"] = cid.upper()
        elif mode_now == "noncanonical_spacing_verdict":
            row["answer"] = "VERDICT :APPROVE"
        elif mode_now == "leading_ws_verdict":
            row["answer"] = "  VERDICT: APPROVE"
        elif mode_now == "trailing_ws_verdict":
            row["answer"] = "VERDICT: APPROVE  "
        elif mode_now == "inline_code_contradiction":
            row["answer"] = "VERDICT: APPROVE\n`VERDICT: REQUEST_CHANGES`"
        elif mode_now == "list_item_contradiction":
            row["answer"] = "VERDICT: APPROVE\n- VERDICT: REQUEST_CHANGES"
        elif mode_now == "conflicting_call_id":
            row["call_id"] = "deadbeef" * 4
        self._send_json(200, row)


class TestMergeWatcherCliDefaultBroker(unittest.TestCase):
    def _start_server(self, mode):
        _BrokerHandler.seen = []
        _BrokerHandler.mode = mode
        server = ThreadingHTTPServer(("127.0.0.1", 0), _BrokerHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        def _cleanup():
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
        self.addCleanup(_cleanup)
        return server.server_address[1]

    def _run_cli(self, broker_url, extra):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        root = Path(td.name)
        state_path = root / "state.json"
        policy_file = root / "policy.json"
        policy_file.write_text(json.dumps({"allowed_repos": [mw.FULL_REPO], "protected_paths": [".github/", ".sov-qa/", "packs/"], "standing_rules": [], "required_checks": ["ci"]}), encoding="utf-8")
        token_file = root / "token.txt"
        token_file.write_text(mw.TOKEN, encoding="utf-8")
        argv = ["--owner", mw.OWNER, "--repo", mw.REPO, "--state-path", str(state_path), "--policy", str(policy_file), "--sov-agent-token-file", str(token_file), "--hold-path", str(root / "NO_HOLD"), "--broker-url", broker_url, "--dry-run"] + list(extra)
        recorded = []
        def fake_scoped(*, cmd=None):
            recorded.append(cmd)
            yield mw.TOKEN
        orig_reconcile = merge_watcher.reconcile_merge_queue
        def wrapped(*a, **kw):
            kw["opener"] = mw.build_opener()
            return orig_reconcile(*a, **kw)
        with mock.patch.object(merge_watcher, "scoped_read_token", contextlib.contextmanager(fake_scoped)):
            with mock.patch.object(merge_watcher, "reconcile_merge_queue", wrapped):
                code, payload = _run_main(argv)
        return code, payload, recorded

    def test_cli_scoped_read_token_cmd_and_real_http_attestation_endpoints(self):
        port = self._start_server("ok")
        for suffix in ("", "/v1"):
            broker_url = "http://127.0.0.1:" + str(port) + suffix
            code, payload, recorded = self._run_cli(broker_url, [])
            self.assertEqual(code, 0)
            self.assertIs(payload.get("ok"), True)
            self.assertEqual(len(payload.get("would_merge") or []), 1)
            self.assertEqual(payload.get("blocked"), [])
            self.assertIs(recorded[-1], None)
            code2, payload2, recorded2 = self._run_cli(broker_url, ["--read-token-cmd", "/usr/local/sbin/tok --flag"])
            self.assertEqual(code2, 0)
            self.assertIs(payload2.get("ok"), True)
            self.assertEqual(len(payload2.get("would_merge") or []), 1)
            self.assertEqual(payload2.get("blocked"), [])
            self.assertEqual(recorded2[-1], ["/usr/local/sbin/tok", "--flag"])
        seen = list(_BrokerHandler.seen)
        self.assertFalse(any("/v1/v1" in p for p in seen))
        for cid in (mw.CALL_META, mw.CALL_GOOGLE):
            self.assertTrue(any(p == "/v1/calls/" + cid + "/attestation" for p in seen), cid)
            self.assertTrue(any(p == "/v1/calls/" + cid for p in seen), cid)
        self.assertTrue(any(p == "/v1/calls/" + "3" * 32 + "/attestation" for p in seen))

    def test_watcher_cli_enforces_strict_author_binding_on_review_checks(self):
        self.addCleanup(setattr, _BrokerHandler, "mode", "ok")
        author_path = "/v1/calls/" + "3" * 32 + "/attestation"
        port = self._start_server("author_bare_repo")
        broker_url = "http://127.0.0.1:%d" % port
        for mode in ("author_bare_repo", "author_wrong_sha"):
            with self.subTest(mode):
                _BrokerHandler.mode = mode
                # Reset per subtest so each subtest asserts ONLY against its own broker requests.
                _BrokerHandler.seen = []
                code, payload, _recorded = self._run_cli(broker_url, [])
                self.assertEqual(code, 0)
                self.assertEqual(payload["would_merge"], [])
                self.assertEqual(len(payload["blocked"]), 1)
                self.assertEqual(payload["blocked"][0]["blocked_reason"], "invalid_attestation")
                seen = list(_BrokerHandler.seen)
                self.assertTrue(any(p == author_path for p in seen), (mode, seen))

    def test_run_merge_job_verdict_free_author_call_via_real_http(self):
        import subprocess

        port = self._start_server("ok")
        broker_url = "http://127.0.0.1:" + str(port)
        author_cid = "3" * 32

        def _make_opener():
            # Only a plain 'ci' check run: NO review/cross-family check runs, so the
            # ONLY author evidence is the verdict-free HTTP author attestation.
            pr = mw.make_pr(files_changed=1)
            return mw.FakeGitHubOpener(
                prs=[pr],
                details={mw.PR: pr},
                files={mw.PR: ["src/app.py"]},
                check_runs={mw.HEAD_SHA: [mw.ci_run("ci", 10)]},
            )

        class _Runner:
            def __init__(self):
                self.calls = []

            def __call__(self, cmd, *args, **kwargs):
                self.calls.append((cmd, args, kwargs))
                return subprocess.CompletedProcess(cmd, 0, stdout="9" * 40 + "\n", stderr="")

        runner = _Runner()
        policy = {
            "allowed_repos": [mw.FULL_REPO],
            "protected_paths": [".github/", ".sov-qa/", "packs/"],
            "standing_rules": [],
            "required_checks": ["ci"],
        }
        approvals = [
            {"call_id": mw.CALL_META, "verdict": "APPROVE", "head_sha": mw.HEAD_SHA, "family": "meta", "author_family": "anthropic", "author_call_id": author_cid},
            {"call_id": mw.CALL_GOOGLE, "verdict": "APPROVE", "head_sha": mw.HEAD_SHA, "family": "google", "author_family": "anthropic", "author_call_id": author_cid},
        ]

        job_result = run_merge_job(
            owner=mw.OWNER,
            repo=mw.REPO,
            pr=mw.PR,
            head_sha=mw.HEAD_SHA,
            policy=policy,
            approvals=approvals,
            github_token=mw.TOKEN,
            broker_fetch_fn=lambda cid: fetch_broker_attestation(broker_url, cid, mw.TOKEN),
            author_broker_fetch_fn=lambda cid: fetch_broker_author_attestation(broker_url, cid, mw.TOKEN),
            opener=_make_opener(),
            merge_runner=runner,
            now=mw.NOW,
        )
        self.assertIs(job_result.get("merged"), True)
        self.assertEqual(len(runner.calls), 1)
        seen = list(_BrokerHandler.seen)
        self.assertTrue(any(p == "/v1/calls/" + author_cid + "/attestation" for p in seen))

        # Negative: without author_broker_fetch_fn and with no trusted check run,
        # the job must fail closed -- proving the HTTP author path is load-bearing.
        calls_before = len(runner.calls)
        neg_result = run_merge_job(
            owner=mw.OWNER,
            repo=mw.REPO,
            pr=mw.PR,
            head_sha=mw.HEAD_SHA,
            policy=policy,
            approvals=approvals,
            github_token=mw.TOKEN,
            broker_fetch_fn=lambda cid: fetch_broker_attestation(broker_url, cid, mw.TOKEN),
            author_broker_fetch_fn=None,
            opener=_make_opener(),
            merge_runner=runner,
            now=mw.NOW,
        )
        self.assertIs(neg_result.get("merged"), False)
        self.assertEqual(len(runner.calls), calls_before)

        # Negative: author attestation whose finished_at is missing or AFTER the
        # head commit timestamp (2026-01-01T00:05:00Z) must fail closed.
        def _restore_mode():
            _BrokerHandler.mode = "ok"

        self.addCleanup(_restore_mode)
        for bad_mode in ("author_missing_finished_at", "author_late_finished_at"):
            with self.subTest(author_mode=bad_mode):
                _BrokerHandler.mode = bad_mode
                _BrokerHandler.seen = []
                calls_before_bad = len(runner.calls)
                bad_result = run_merge_job(
                    owner=mw.OWNER,
                    repo=mw.REPO,
                    pr=mw.PR,
                    head_sha=mw.HEAD_SHA,
                    policy=policy,
                    approvals=approvals,
                    github_token=mw.TOKEN,
                    broker_fetch_fn=lambda cid: fetch_broker_attestation(broker_url, cid, mw.TOKEN),
                    author_broker_fetch_fn=lambda cid: fetch_broker_author_attestation(broker_url, cid, mw.TOKEN),
                    opener=_make_opener(),
                    merge_runner=runner,
                    now=mw.NOW,
                )
                self.assertIs(bad_result.get("merged"), False)
                self.assertEqual(bad_result.get("blocked_reason"), "invalid_attestation")
                self.assertEqual(len(runner.calls), calls_before_bad)
                self.assertIn("/v1/calls/" + author_cid + "/attestation", list(_BrokerHandler.seen))
        _BrokerHandler.mode = "ok"

    def test_cli_default_http_broker_fails_closed_on_500_and_non_dict(self):
        port = self._start_server('ok')
        broker_url = 'http://127.0.0.1:' + str(port)
        self.addCleanup(setattr, _BrokerHandler, 'fault_modes', {})
        self.addCleanup(setattr, _BrokerHandler, 'mode', 'ok')
        author_cid = '3' * 32
        author_path = '/v1/calls/' + author_cid + '/attestation'
        review_cid = mw.CALL_META
        review_path = '/v1/calls/' + review_cid + '/attestation'

        def _reset(fault_modes):
            _BrokerHandler.mode = 'ok'
            _BrokerHandler.fault_modes = dict(fault_modes)
            _BrokerHandler.seen = []
            _BrokerHandler.requests_seen = []

        def _hit(target):
            return any(p.split('?', 1)[0] == target for p in list(_BrokerHandler.requests_seen))

        with self.subTest('all_200_control'):
            _reset({})
            code, payload, recorded = self._run_cli(broker_url, [])
            self.assertEqual(payload.get('blocked') or [], [], payload)
            self.assertTrue(payload.get('would_merge'), payload)
            self.assertTrue(_hit(author_path), _BrokerHandler.requests_seen)
            self.assertTrue(_hit(review_path), _BrokerHandler.requests_seen)

        for fault in ('500', 'list'):
            with self.subTest(target='author', fault=fault):
                _reset({author_cid: fault})
                code, payload, recorded = self._run_cli(broker_url, [])
                self.assertTrue(_hit(author_path), _BrokerHandler.requests_seen)
                self.assertEqual(payload.get('would_merge'), [])
                blocked = payload.get('blocked') or []
                self.assertTrue(blocked)
                self.assertIn(blocked[0].get('blocked_reason'), ('broker_fetch_failed', 'invalid_attestation'))
            with self.subTest(target='review', fault=fault):
                _reset({review_cid: fault})
                code, payload, recorded = self._run_cli(broker_url, [])
                self.assertTrue(_hit(review_path), _BrokerHandler.requests_seen)
                self.assertEqual(payload.get('would_merge'), [])
                blocked = payload.get('blocked') or []
                self.assertTrue(blocked)
                self.assertEqual(blocked[0].get('blocked_reason'), 'broker_fetch_failed')

    def test_cli_broker_fallback_rejects_bad_call_rows(self):
        port = self._start_server("ok")
        broker_url = "http://127.0.0.1:" + str(port)
        for mode in ("missing_id", "wrong_id", "malformed_verdict", "contradictory_verdict", "structured_without_answer", "noncanonical_verdict", "noncanonical_spacing_verdict", "leading_ws_verdict", "trailing_ws_verdict", "inline_code_contradiction", "list_item_contradiction", "conflicting_call_id"):
            with self.subTest(mode=mode):
                _BrokerHandler.mode = mode
                _BrokerHandler.seen = []
                code, payload, recorded = self._run_cli(broker_url, [])
                self.assertEqual(payload.get("would_merge"), [])
                blocked = payload.get("blocked") or []
                self.assertTrue(blocked)
                self.assertEqual(blocked[0].get("blocked_reason"), "broker_fetch_failed")
        with self.subTest(mode="case_only_id"):
            _BrokerHandler.mode = "case_only_id"
            with self.assertRaises(MergeJobError):
                fetch_broker_attestation(broker_url, "a" * 32, mw.TOKEN)
        with self.subTest(mode="conflicting_call_id_fetch_and_publish"):
            import inspect
            import sys

            _BrokerHandler.mode = "conflicting_call_id"
            _BrokerHandler.seen = []
            with self.assertRaises(MergeJobError):
                fetch_broker_attestation(broker_url, "a" * 32, mw.TOKEN)
            self.assertIn("/v1/calls/" + "a" * 32, list(_BrokerHandler.seen))

            github = pub.make_github()
            broker = pub.make_broker()
            broker.calls[pub.REVIEW_META]["call_id"] = "deadbeef" * 4
            with self.assertRaises(ReviewJobError) as ctx:
                _publish(github, broker)
            self.assertEqual(ctx.exception.code, 'invalid_review_attestation')
            self.assertEqual(github.posts, [])


class TestEtagDiscovery(unittest.TestCase):
    def _state_path(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        return Path(td.name) / "state.json"

    def test_etag_not_cached_when_open_pr_awaits_reviews_then_merges(self):
        state_path = self._state_path()
        opener = mw.build_opener()
        opener.etag = '"etag-pr10"'
        opener.check_runs[mw.HEAD_SHA] = [mw.ci_run("ci", 21)]
        result, state = _reconcile_result_and_state(mw.call_reconcile(opener, state_path, merge_runner=mw.FakeMergeRunner()), state_path)
        self.assertEqual(result.get("candidates_found"), 0)
        self.assertNotIn(mw.REPO, state.get("etags") or {})
        opener.check_runs[mw.HEAD_SHA] = mw.approval_runs()
        opener.etag = '"etag-pr10"'
        before = len(getattr(opener, "requests", []) or [])
        result2, state2 = _reconcile_result_and_state(mw.call_reconcile(opener, state_path, merge_runner=mw.FakeMergeRunner()), state_path)
        self.assertEqual(_sent_if_none_match(opener), [])
        self.assertEqual(result2.get("not_modified"), 0)
        self.assertEqual(result2.get("candidates_found"), 1)
        merged = result2.get("merged") or result2.get("would_merge") or []
        self.assertEqual(len(merged), 1)

    def test_stale_idle_etag_evicted_when_ineligible_pr_opens(self):
        state_path = self._state_path()
        opener = mw.build_opener()
        opener.prs = []
        opener.etag = '"etag-idle"'
        result0, state0 = _reconcile_result_and_state(mw.call_reconcile(opener, state_path, merge_runner=mw.FakeMergeRunner()), state_path)
        self.assertIn(mw.REPO, state0.get("etags") or {})
        self.assertIn(mw.REPO, state0.get("etag_verified_empty") or {})
        opener2 = mw.build_opener()
        opener2.etag = '"etag-pr10"'
        opener2.check_runs[mw.HEAD_SHA] = [mw.ci_run("ci", 21)]
        result1, state1 = _reconcile_result_and_state(mw.call_reconcile(opener2, state_path, merge_runner=mw.FakeMergeRunner()), state_path)
        self.assertEqual(result1.get("candidates_found"), 0)
        self.assertNotIn(mw.REPO, state1.get("etags") or {})
        opener2.check_runs[mw.HEAD_SHA] = mw.approval_runs()
        opener2.etag = '"etag-pr10"'
        result2, state2 = _reconcile_result_and_state(mw.call_reconcile(opener2, state_path, merge_runner=mw.FakeMergeRunner()), state_path)
        self.assertEqual(result2.get("candidates_found"), 1)
        merged = result2.get("merged") or result2.get("would_merge") or []
        self.assertEqual(len(merged), 1)

    def test_legacy_round2_etag_does_not_skip_open_pr(self):
        legacy_processed = {"legacy-pr-7": {"head_sha": "b" * 40, "outcome": "merged", "status": "merged", "attempts": 1}}
        legacy_escalations = {"legacy-pr-8": {"head_sha": "c" * 40, "reason": "ci_failed"}}
        for legacy_etag in ("etag-pr10", "*"):
            with self.subTest(legacy_etag=legacy_etag):
                state_path = self._state_path()
                state_path.write_text(json.dumps({"etags": {mw.REPO: legacy_etag}, "processed": legacy_processed, "escalations": legacy_escalations}), encoding="utf-8")
                loaded = merge_watcher.load_watcher_state(state_path)
                self.assertNotIn(mw.REPO, loaded.get("etags") or {})
                self.assertEqual(loaded.get("processed"), legacy_processed)
                self.assertEqual(loaded.get("escalations"), legacy_escalations)
                opener = mw.build_opener()
                opener.etag = '"etag-pr10"'
                result, _state = _reconcile_result_and_state(mw.call_reconcile(opener, state_path, merge_runner=mw.FakeMergeRunner()), state_path)
                self.assertEqual(_sent_if_none_match(opener), [])
                self.assertEqual(result.get("not_modified"), 0)
                self.assertEqual(result.get("candidates_found"), 1)
                merged = result.get("merged") or result.get("would_merge") or []
                self.assertEqual(len(merged), 1)

    def test_unsolicited_304_without_etag_fails_closed(self):
        from sov_qa.pr_picker import fetch_open_prs_with_etag
        from sov_qa.merge_watcher import MergeWatcherError
        import urllib.error
        class _Opener304:
            def open(self, req, timeout=None):
                raise urllib.error.HTTPError(req.full_url, 304, "Not Modified", {}, io.BytesIO(b""))
        opener304 = _Opener304()
        with self.assertRaises((ValueError, RuntimeError, urllib.error.HTTPError)):
            fetch_open_prs_with_etag(mw.OWNER, mw.REPO, github_token=mw.TOKEN, etag=None, opener=opener304)
        with self.assertRaises(ValueError) as cm_empty_etag:
            fetch_open_prs_with_etag(mw.OWNER, mw.REPO, github_token=mw.TOKEN, etag='', opener=opener304)
        self.assertIn('invalid_etag', str(cm_empty_etag.exception))
        with self.assertRaises(ValueError) as cm_blank_etag:
            fetch_open_prs_with_etag(mw.OWNER, mw.REPO, github_token=mw.TOKEN, etag='   ', opener=opener304)
        self.assertIn('invalid_etag', str(cm_blank_etag.exception))
        def fake_fetch(*args, **kwargs):
            return {"not_modified": True, "etag": "stale", "prs": None, "status": 304}
        state_path = self._state_path()
        opener = mw.build_opener()
        with mock.patch.object(merge_watcher, "fetch_open_prs_with_etag", fake_fetch):
            with self.assertRaises(MergeWatcherError) as cm:
                mw.call_reconcile(opener, state_path, merge_runner=mw.FakeMergeRunner())
        self.assertEqual(cm.exception.code, "unexpected_not_modified")
        state_path_empty_etag = self._state_path()
        state_path_empty_etag.write_text(json.dumps({'etags': {mw.REPO: ''}, 'etag_verified_empty': {mw.REPO: ''}, 'processed': {}, 'escalations': {}}), encoding='utf-8')
        opener_empty_etag = mw.build_opener()
        with self.assertRaises(MergeWatcherError) as cm_empty_state:
            mw.call_reconcile(opener_empty_etag, state_path_empty_etag, merge_runner=mw.FakeMergeRunner())
        self.assertEqual(cm_empty_state.exception.code, 'watcher_state_read_failed')
        state_path_blank_etag = self._state_path()
        state_path_blank_etag.write_text(json.dumps({'etags': {mw.REPO: '   '}, 'etag_verified_empty': {mw.REPO: '   '}, 'processed': {}, 'escalations': {}}), encoding='utf-8')
        opener_blank_etag = mw.build_opener()
        with self.assertRaises(MergeWatcherError) as cm_blank_state:
            mw.call_reconcile(opener_blank_etag, state_path_blank_etag, merge_runner=mw.FakeMergeRunner())
        self.assertEqual(cm_blank_state.exception.code, 'watcher_state_read_failed')

    def test_wildcard_and_malformed_etags_never_cached_sent_or_accepted(self):
        from sov_qa.pr_picker import fetch_open_prs_with_etag, PRPickerError
        from sov_qa.merge_watcher import MergeWatcherError

        class _NetworkForbiddenOpener:
            def __init__(self):
                self.requests = []

            def open(self, req, timeout=None):
                self.requests.append(getattr(req, "full_url", req))
                raise AssertionError("invalid etag must be rejected before any network request")

        valid_state_path = self._state_path()
        valid_state_path.write_text(json.dumps({"etags": {mw.REPO: '"etag-valid"'}, "etag_verified_empty": {mw.REPO: '"etag-valid"'}, "processed": {}, "escalations": {}}), encoding="utf-8")
        self.assertEqual(merge_watcher.load_watcher_state(valid_state_path)["etags"][mw.REPO], '"etag-valid"')
        legacy_processed = {"legacy-pr-7": {"head_sha": "b" * 40, "outcome": "merged", "status": "merged", "attempts": 1}}
        legacy_escalations = {"legacy-pr-8": {"head_sha": "c" * 40, "reason": "ci_failed"}}
        for strict_bad_etag in ("*", "", "   ", "etag-unquoted", '"a", "b"'):
            with self.subTest(strict_bad_etag=strict_bad_etag):
                strict_path = self._state_path()
                strict_path.write_text(json.dumps({"etags": {mw.REPO: strict_bad_etag}, "etag_verified_empty": {mw.REPO: strict_bad_etag}, "processed": {}, "escalations": {}}), encoding="utf-8")
                with self.assertRaises((MergeWatcherError, ValueError)):
                    merge_watcher.load_watcher_state(strict_path)
                save_path = self._state_path()
                with self.assertRaises((MergeWatcherError, ValueError)):
                    merge_watcher.save_watcher_state(save_path, {"etags": {mw.REPO: strict_bad_etag}, "etag_verified_empty": {mw.REPO: strict_bad_etag}, "processed": {}, "escalations": {}})
                self.assertFalse(save_path.exists())
                strict_forbidden_opener = _NetworkForbiddenOpener()
                with self.assertRaises((ValueError, PRPickerError)) as cm_strict_fetch:
                    fetch_open_prs_with_etag(mw.OWNER, mw.REPO, github_token=mw.TOKEN, etag=strict_bad_etag, opener=strict_forbidden_opener)
                self.assertIn("invalid_etag", str(cm_strict_fetch.exception))
                self.assertEqual(strict_forbidden_opener.requests, [])
                legacy_path = self._state_path()
                legacy_path.write_text(json.dumps({"etags": {mw.REPO: strict_bad_etag}, "processed": legacy_processed, "escalations": legacy_escalations}), encoding="utf-8")
                legacy_loaded = merge_watcher.load_watcher_state(legacy_path)
                self.assertNotIn(mw.REPO, legacy_loaded.get("etags") or {})
                self.assertEqual(legacy_loaded.get("processed"), legacy_processed)
                self.assertEqual(legacy_loaded.get("escalations"), legacy_escalations)
        for bad_etag in ("*", '"a", "b"', "etag-unquoted"):
            with self.subTest(bad_etag=bad_etag):
                state_path = self._state_path()
                empty_opener = mw.FakeGitHubOpener(prs=[], details={}, files={}, check_runs={}, etag=bad_etag)
                first_result, _first_state = _reconcile_result_and_state(mw.call_reconcile(empty_opener, state_path, merge_runner=mw.FakeMergeRunner()), state_path)
                self.assertEqual(first_result.get("not_modified"), 0)
                self.assertEqual(first_result.get("candidates_found"), 0)
                self.assertNotIn(mw.REPO, merge_watcher.load_watcher_state(state_path).get("etags") or {})
                second_result, _second_state = _reconcile_result_and_state(mw.call_reconcile(empty_opener, state_path, merge_runner=mw.FakeMergeRunner()), state_path)
                self.assertEqual(second_result.get("not_modified"), 0)
                self.assertEqual(_sent_if_none_match(empty_opener), [])
                self.assertNotIn(mw.REPO, merge_watcher.load_watcher_state(state_path).get("etags") or {})
                opened_opener = mw.build_opener()
                opened_opener.etag = bad_etag
                third_result, _third_state = _reconcile_result_and_state(mw.call_reconcile(opened_opener, state_path, merge_runner=mw.FakeMergeRunner()), state_path)
                self.assertEqual(_sent_if_none_match(opened_opener), [])
                self.assertEqual(third_result.get("not_modified"), 0)
                self.assertEqual(third_result.get("candidates_found"), 1)
                self.assertNotIn(mw.REPO, merge_watcher.load_watcher_state(state_path).get("etags") or {})

                poisoned_path = self._state_path()
                poisoned_path.write_text(json.dumps({"etags": {mw.REPO: bad_etag}, "etag_verified_empty": {mw.REPO: bad_etag}, "processed": {}, "escalations": {}}), encoding="utf-8")
                with self.assertRaises((MergeWatcherError, ValueError)):
                    merge_watcher.load_watcher_state(poisoned_path)
                poisoned_opener = mw.build_opener()
                with self.assertRaises(MergeWatcherError) as cm_poisoned:
                    mw.call_reconcile(poisoned_opener, poisoned_path, merge_runner=mw.FakeMergeRunner())
                self.assertEqual(cm_poisoned.exception.code, "watcher_state_read_failed")
                self.assertEqual(_sent_if_none_match(poisoned_opener), [])

                forbidden_opener = _NetworkForbiddenOpener()
                with self.assertRaises((ValueError, PRPickerError)) as cm_fetch:
                    fetch_open_prs_with_etag(mw.OWNER, mw.REPO, github_token=mw.TOKEN, etag=bad_etag, opener=forbidden_opener)
                self.assertIn("invalid_etag", str(cm_fetch.exception))
                self.assertEqual(forbidden_opener.requests, [])


    def test_304_mismatched_etag_fails_closed_and_weak_equivalent_succeeds(self):
        import urllib.error
        from email.message import Message

        class _NotModifiedOpener:
            def __init__(self, response_etag):
                self.response_etag = response_etag
                self.sent = []

            def open(self, req, timeout=None):
                sent = req.get_header('If-none-match') if hasattr(req, 'get_header') else None
                self.sent.append(sent)
                headers = Message()
                headers['ETag'] = self.response_etag
                url = req.full_url if hasattr(req, 'full_url') else str(req)
                raise urllib.error.HTTPError(url, 304, 'Not Modified', headers, io.BytesIO(b''))

        sent_etag = '"empty-v1"'

        def _err_text(exc):
            return str(exc) + ' ' + str(getattr(exc, 'code', ''))

        with self.subTest('strong_mismatch_fails_closed'):
            opener = _NotModifiedOpener('"different-v2"')
            with self.assertRaises(PRPickerError) as cm:
                fetch_open_prs_with_etag(mw.OWNER, mw.REPO, github_token=mw.TOKEN, etag=sent_etag, opener=opener)
            self.assertIn('etag_mismatch', _err_text(cm.exception))
            self.assertEqual(opener.sent, [sent_etag])

        with self.subTest('weak_equivalent_succeeds'):
            opener = _NotModifiedOpener('W/"empty-v1"')
            result = fetch_open_prs_with_etag(mw.OWNER, mw.REPO, github_token=mw.TOKEN, etag=sent_etag, opener=opener)
            self.assertIs(_field(result, 'not_modified'), True)
            self.assertEqual(opener.sent, [sent_etag])

        with self.subTest('malformed_star_fails_closed'):
            opener = _NotModifiedOpener('*')
            with self.assertRaises(PRPickerError) as cm_star:
                fetch_open_prs_with_etag(mw.OWNER, mw.REPO, github_token=mw.TOKEN, etag=sent_etag, opener=opener)
            self.assertIn('etag_mismatch', _err_text(cm_star.exception))
            self.assertEqual(opener.sent, [sent_etag])


class TestVerifyTwoFamily(unittest.TestCase):
    def _entry(self, cid, family, author_family=None):
        e = {"call_id": cid, "verdict": "APPROVE", "head_sha": mw.HEAD_SHA, "family": family}
        if author_family is not None:
            e["author_family"] = author_family
        return e

    def _passing_broker(self):
        return {
            mw.CALL_META: {"ok": True, "verdict": "APPROVE", "id": mw.CALL_META, "call_id": mw.CALL_META, "state": "done", "target_repo": mw.FULL_REPO, "head_sha": mw.HEAD_SHA, "review_tier": "top", "family": "meta", "author_family": "openai"},
            mw.CALL_GOOGLE: {"ok": True, "verdict": "APPROVE", "id": mw.CALL_GOOGLE, "call_id": mw.CALL_GOOGLE, "state": "done", "target_repo": mw.FULL_REPO, "head_sha": mw.HEAD_SHA, "review_tier": "top", "family": "google", "author_family": "openai"},
        }

    def test_unavailable_family_rejected_and_merge_runner_not_called(self):
        passing = self._passing_broker()
        ok0, reason0 = _ok_reason(verify_two_family_approves([self._entry(mw.CALL_META, "meta", author_family="openai"), self._entry(mw.CALL_GOOGLE, "google", author_family="openai")], target_repo=mw.FULL_REPO, head_sha=mw.HEAD_SHA, broker_fetch_fn=lambda cid: dict(passing[cid])))
        self.assertIs(ok0, True)
        self.assertEqual(reason0, "two_family_approves")
        approvals = [self._entry(mw.CALL_META, "UNAVAILABLE", author_family="openai"), self._entry(mw.CALL_GOOGLE, "google", author_family="openai")]
        broker_data = self._passing_broker()
        broker_data[mw.CALL_META]["family"] = "UNAVAILABLE"
        def fetch(cid):
            return dict(broker_data[cid])
        ok, reason = _ok_reason(verify_two_family_approves(approvals, target_repo=mw.FULL_REPO, head_sha=mw.HEAD_SHA, broker_fetch_fn=fetch))
        self.assertIs(ok, False)
        self.assertEqual(reason, "invalid_attestation")
        class _RecordingBroker:
            def __init__(self, records):
                self.records = records
                self.calls = []

            def __call__(self, cid):
                self.calls.append(cid)
                return dict(self.records[cid])

        def _run_job(meta_family):
            records = {cid: dict(rec) for cid, rec in mw.broker_records().items()}
            records[mw.CALL_META]["family"] = meta_family
            review_broker = _RecordingBroker(records)
            author_broker = mw.FakeBrokerFetcher(mw.author_broker_records())
            job_runner = mw.FakeMergeRunner()
            job_approvals = [
                {"call_id": mw.CALL_META, "verdict": "APPROVE", "head_sha": mw.HEAD_SHA, "family": meta_family, "author_family": "anthropic"},
                {"call_id": mw.CALL_GOOGLE, "verdict": "APPROVE", "head_sha": mw.HEAD_SHA, "family": "google", "author_family": "anthropic"},
            ]
            res = run_merge_job(owner=mw.OWNER, repo=mw.REPO, pr=mw.PR, head_sha=mw.HEAD_SHA, policy={"allowed_repos": [mw.FULL_REPO], "protected_paths": [], "standing_rules": [], "required_checks": ["ci"]}, approvals=job_approvals, github_token=mw.TOKEN, broker_fetch_fn=review_broker, author_broker_fetch_fn=author_broker, opener=mw.build_opener(), merge_runner=job_runner, now=mw.NOW)
            return res, review_broker, author_broker, job_runner

        job_result, broker, author_broker, runner = _run_job("UNAVAILABLE")
        self.assertTrue(author_broker.calls)
        self.assertTrue(broker.calls)
        self.assertEqual(runner.calls, [])
        self.assertIs(job_result.get("merged"), False)
        self.assertEqual(job_result.get("blocked_reason"), "invalid_attestation")
        control, control_broker, control_author, control_runner = _run_job("meta")
        self.assertTrue(control_author.calls)
        self.assertTrue(control_broker.calls)
        self.assertIs(control.get("merged"), True, control)
        self.assertEqual(len(control_runner.calls), 1)

    def test_entry_family_mismatch_and_author_family_collision_rejected(self):
        passing = self._passing_broker()
        ok0, reason0 = _ok_reason(verify_two_family_approves([self._entry(mw.CALL_META, "meta", author_family="openai"), self._entry(mw.CALL_GOOGLE, "google", author_family="openai")], target_repo=mw.FULL_REPO, head_sha=mw.HEAD_SHA, broker_fetch_fn=lambda cid: dict(passing[cid])))
        self.assertIs(ok0, True)
        self.assertEqual(reason0, "two_family_approves")
        approvals_a = [self._entry(mw.CALL_META, "meta", author_family="openai"), self._entry(mw.CALL_GOOGLE, "google", author_family="openai")]
        broker_a = self._passing_broker()
        broker_a[mw.CALL_META]["family"] = "google"
        ok, reason = _ok_reason(verify_two_family_approves(approvals_a, target_repo=mw.FULL_REPO, head_sha=mw.HEAD_SHA, broker_fetch_fn=lambda cid: dict(broker_a[cid])))
        self.assertIs(ok, False)
        self.assertEqual(reason, "invalid_attestation")
        approvals_b = [self._entry(mw.CALL_META, "meta", author_family="meta"), self._entry(mw.CALL_GOOGLE, "google", author_family="openai")]
        broker_b = self._passing_broker()
        ok2, reason2 = _ok_reason(verify_two_family_approves(approvals_b, target_repo=mw.FULL_REPO, head_sha=mw.HEAD_SHA, broker_fetch_fn=lambda cid: dict(broker_b[cid])))
        self.assertIs(ok2, False)
        self.assertEqual(reason2, "invalid_attestation")

    def test_author_attestation_with_conflicting_id_and_call_id_rejected_by_verify_and_fetch(self):
        import inspect
        import json
        import sys

        merge_mod = sys.modules[verify_two_family_approves.__module__]
        fetch_author = merge_mod.fetch_broker_author_attestation
        merge_error = merge_mod.MergeJobError
        author_cid = "3" * 32
        broker = {
            cid: {k: v for k, v in rec.items() if k != "author_family"}
            for cid, rec in self._passing_broker().items()
        }
        self.assertNotIn(author_cid, broker)
        fetch = lambda cid: dict(broker[cid])
        approvals = [
            self._entry(mw.CALL_META, "meta", author_family="anthropic"),
            self._entry(mw.CALL_GOOGLE, "google", author_family="anthropic"),
        ]
        clean_author = {
            "ok": True,
            "state": "done",
            "caller": "sovworks-author",
            "call_id": author_cid,
            "id": author_cid,
            "target_repo": mw.FULL_REPO,
            "target_branch": "feature",
            "head_sha": mw.HEAD_SHA,
            "family": "anthropic",
            "finished_at": 1767225600.0,
        }
        conflict_author = dict(clean_author, id="4" * 32)
        self.assertEqual(conflict_author["call_id"], author_cid)
        self.assertNotEqual(conflict_author["id"], author_cid)

        def _verify(author_rec):
            return _ok_reason(
                verify_two_family_approves(
                    approvals,
                    target_repo=mw.FULL_REPO,
                    head_sha=mw.HEAD_SHA,
                    broker_fetch_fn=fetch,
                    author_call_id=author_cid,
                    author_broker_fetch_fn=lambda cid: dict(author_rec),
                    expected_branch="feature",
                    head_commit_ts=1767225900.0,
                )
            )

        ok, reason = _verify(clean_author)
        self.assertIs(ok, True)
        self.assertEqual(reason, "two_family_approves")
        ok2, reason2 = _verify(conflict_author)
        self.assertIs(ok2, False)
        self.assertEqual(reason2, "invalid_attestation")
        missing_finished = {k: v for k, v in clean_author.items() if k != "finished_at"}
        self.assertNotIn("finished_at", missing_finished)
        late_finished = dict(clean_author, finished_at=1767226200.0)
        for label, bad_author in (("missing_finished_at", missing_finished), ("post_commit_finished_at", late_finished)):
            with self.subTest(label):
                ok_b, reason_b = _verify(bad_author)
                self.assertIs(ok_b, False)
                self.assertEqual(reason_b, "invalid_attestation")

        class _Resp:
            def __init__(self, payload):
                self.status = 200
                self._body = json.dumps(payload).encode("utf-8")

            def read(self, *args):
                return self._body

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        class _Opener:
            handlers = []

            def __init__(self, payload):
                self._payload = payload

            def open(self, req, timeout=30):
                return _Resp(self._payload)

        base_url = "http://127.0.0.1:18790"
        fetch_author(base_url, author_cid, mw.TOKEN, opener=_Opener(clean_author))
        with self.assertRaises(merge_error):
            fetch_author(base_url, author_cid, mw.TOKEN, opener=_Opener(conflict_author))

    def test_cross_entry_author_family_collision_and_partial_declaration_rejected(self):
        broker = self._passing_broker()
        fetch = lambda cid: dict(broker[cid])
        baseline = [self._entry(mw.CALL_META, "meta", author_family="openai"), self._entry(mw.CALL_GOOGLE, "google", author_family="openai")]
        ok, reason = _ok_reason(verify_two_family_approves(baseline, target_repo=mw.FULL_REPO, head_sha=mw.HEAD_SHA, broker_fetch_fn=fetch))
        self.assertIs(ok, True)
        self.assertEqual(reason, "two_family_approves")
        cases = [
            ("order1", [self._entry(mw.CALL_GOOGLE, "google"), self._entry(mw.CALL_META, "meta", author_family="google")]),
            ("order2", [self._entry(mw.CALL_META, "meta", author_family="google"), self._entry(mw.CALL_GOOGLE, "google")]),
            ("partial", [self._entry(mw.CALL_GOOGLE, "google", author_family="openai"), self._entry(mw.CALL_META, "meta")]),
            ("consistent_colliding", [self._entry(mw.CALL_GOOGLE, "google", author_family="google"), self._entry(mw.CALL_META, "meta", author_family="google")]),
        ]
        for label, approvals in cases:
            with self.subTest(label=label):
                ok_case, reason_case = _ok_reason(verify_two_family_approves(approvals, target_repo=mw.FULL_REPO, head_sha=mw.HEAD_SHA, broker_fetch_fn=fetch))
                self.assertIs(ok_case, False)
                self.assertEqual(reason_case, "invalid_attestation")
        omitted_family_entries = [self._entry(mw.CALL_META, "meta", author_family="openai"), self._entry(mw.CALL_GOOGLE, "google", author_family="openai")]
        for entry in omitted_family_entries:
            entry.pop("family", None)
        extra_cases = [
            ("omitted_family", omitted_family_entries),
            ("explicit_family_none", [self._entry(mw.CALL_META, None, author_family="openai"), self._entry(mw.CALL_GOOGLE, None, author_family="openai")]),
            ("omitted_author_family_all", [self._entry(mw.CALL_META, "meta"), self._entry(mw.CALL_GOOGLE, "google")]),
            ("explicit_author_family_none_all", [self._entry(mw.CALL_META, "meta", author_family=None), self._entry(mw.CALL_GOOGLE, "google", author_family=None)]),
        ]
        for label, approvals in extra_cases:
            with self.subTest(label=label):
                ok_case, reason_case = _ok_reason(verify_two_family_approves(approvals, target_repo=mw.FULL_REPO, head_sha=mw.HEAD_SHA, broker_fetch_fn=fetch))
                self.assertIs(ok_case, False)
                self.assertEqual(reason_case, "invalid_attestation")

    def test_submitted_author_family_disagreeing_with_trusted_evidence_rejected(self):
        baseline = [self._entry(mw.CALL_META, "meta", author_family="openai"), self._entry(mw.CALL_GOOGLE, "google", author_family="openai")]
        passing = self._passing_broker()
        ok0, reason0 = _ok_reason(verify_two_family_approves(baseline, target_repo=mw.FULL_REPO, head_sha=mw.HEAD_SHA, broker_fetch_fn=lambda cid: dict(passing[cid])))
        self.assertIs(ok0, True)
        self.assertEqual(reason0, "two_family_approves")
        with self.subTest("broker_author_family_collides_with_reviewer_and_disagrees_with_entries"):
            approvals_c = [self._entry(mw.CALL_META, "meta", author_family="openai"), self._entry(mw.CALL_GOOGLE, "google", author_family="openai")]
            broker_c = self._passing_broker()
            for record_c in broker_c.values():
                record_c["author_family"] = "meta"
            ok_c, reason_c = _ok_reason(verify_two_family_approves(approvals_c, target_repo=mw.FULL_REPO, head_sha=mw.HEAD_SHA, broker_fetch_fn=lambda cid: dict(broker_c[cid])))
            self.assertIs(ok_c, False)
            self.assertEqual(reason_c, "invalid_attestation")
        with self.subTest("zero_trusted_author_evidence"):
            approvals_z = [self._entry(mw.CALL_META, "meta", author_family="openai"), self._entry(mw.CALL_GOOGLE, "google", author_family="openai")]
            broker_z = self._passing_broker()
            for record_z in broker_z.values():
                record_z.pop("author_family", None)
                record_z.pop("expected_author_family", None)
                record_z.pop("author_call_id", None)
            ok_z, reason_z = _ok_reason(verify_two_family_approves(approvals_z, target_repo=mw.FULL_REPO, head_sha=mw.HEAD_SHA, broker_fetch_fn=lambda cid: dict(broker_z[cid])))
            self.assertIs(ok_z, False)
            self.assertEqual(reason_z, "invalid_attestation")
        with self.subTest("run_merge_job_trusted_review_check_runs_disagree_with_submitted"):
            approvals_j = [self._entry(mw.CALL_META, "meta", author_family="openai"), self._entry(mw.CALL_GOOGLE, "google", author_family="openai")]
            broker_j = self._passing_broker()
            for record_j in broker_j.values():
                record_j.pop("author_family", None)
                record_j.pop("expected_author_family", None)
                record_j.pop("author_call_id", None)
            def fetch_j(cid):
                return dict(broker_j[cid])
            runner = mw.FakeMergeRunner()
            author_broker = mw.FakeBrokerFetcher(mw.author_broker_records())
            job_result = run_merge_job(owner=mw.OWNER, repo=mw.REPO, pr=mw.PR, head_sha=mw.HEAD_SHA, policy={"allowed_repos": [mw.FULL_REPO], "protected_paths": [], "standing_rules": [], "required_checks": ["ci"]}, approvals=approvals_j, github_token=mw.TOKEN, broker_fetch_fn=fetch_j, author_broker_fetch_fn=author_broker, opener=mw.build_opener(), merge_runner=runner, now=mw.NOW)
            self.assertTrue(author_broker.calls)
            self.assertIs(job_result.get("merged"), False)
            self.assertEqual(job_result.get("blocked_reason"), "invalid_attestation")
            self.assertEqual(runner.calls, [])
            approvals_ok = [self._entry(mw.CALL_META, "meta", author_family="anthropic"), self._entry(mw.CALL_GOOGLE, "google", author_family="anthropic")]
            control_runner = mw.FakeMergeRunner()
            control_author = mw.FakeBrokerFetcher(mw.author_broker_records())
            control = run_merge_job(owner=mw.OWNER, repo=mw.REPO, pr=mw.PR, head_sha=mw.HEAD_SHA, policy={"allowed_repos": [mw.FULL_REPO], "protected_paths": [], "standing_rules": [], "required_checks": ["ci"]}, approvals=approvals_ok, github_token=mw.TOKEN, broker_fetch_fn=fetch_j, author_broker_fetch_fn=control_author, opener=mw.build_opener(), merge_runner=control_runner, now=mw.NOW)
            self.assertTrue(control_author.calls)
            self.assertIs(control.get("merged"), True, control)
            self.assertEqual(len(control_runner.calls), 1)
        author_cid = "3" * 32
        def _author_scenario(author_record):
            approvals_a = [self._entry(mw.CALL_META, "meta", author_family="anthropic"), self._entry(mw.CALL_GOOGLE, "google", author_family="anthropic")]
            broker_a = self._passing_broker()
            for record_a in broker_a.values():
                record_a.pop("author_family", None)
                record_a.pop("expected_author_family", None)
                record_a.pop("author_call_id", None)
            return _ok_reason(verify_two_family_approves(approvals_a, target_repo=mw.FULL_REPO, head_sha=mw.HEAD_SHA, broker_fetch_fn=lambda cid: dict(broker_a[cid]), author_call_id=author_cid, author_broker_fetch_fn=lambda cid: dict(author_record), expected_branch="feature", head_commit_ts=1767225900.0))
        valid_author_record = {"ok": True, "state": "done", "caller": "sovworks-author", "call_id": author_cid, "target_repo": mw.FULL_REPO, "target_branch": "feature", "head_sha": mw.HEAD_SHA, "family": "anthropic", "finished_at": 1767225600.0}
        with self.subTest("author_call_id_missing_caller_or_review_shaped_rejected"):
            ok_m, reason_m = _author_scenario({"ok": True, "state": "done", "call_id": author_cid, "target_repo": mw.FULL_REPO, "target_branch": "feature", "head_sha": mw.HEAD_SHA, "family": "anthropic", "finished_at": 1767225600.0, "review_tier": "top", "verdict": "APPROVE"})
            self.assertIs(ok_m, False)
            self.assertEqual(reason_m, "invalid_attestation")
        with self.subTest("author_call_id_mismatched_call_id_rejected"):
            ok_x, reason_x = _author_scenario(dict(valid_author_record, call_id="4" * 32))
            self.assertIs(ok_x, False)
            self.assertEqual(reason_x, "invalid_attestation")
        with self.subTest("author_call_id_missing_finished_at_rejected"):
            missing_rec = {k: v for k, v in valid_author_record.items() if k != "finished_at"}
            self.assertNotIn("finished_at", missing_rec)
            ok_f, reason_f = _author_scenario(missing_rec)
            self.assertIs(ok_f, False)
            self.assertEqual(reason_f, "invalid_attestation")
        with self.subTest("author_call_id_post_commit_finished_at_rejected"):
            ok_l, reason_l = _author_scenario(dict(valid_author_record, finished_at=1767226200.0))
            self.assertIs(ok_l, False)
            self.assertEqual(reason_l, "invalid_attestation")
        with self.subTest("author_call_id_valid_sovworks_author_accepted"):
            ok_v, reason_v = _author_scenario(dict(valid_author_record))
            self.assertIs(ok_v, True)
            self.assertEqual(reason_v, "two_family_approves")

    def test_direct_run_merge_job_requires_author_trailer_and_broker(self):
        from urllib.parse import urlparse

        policy = {'allowed_repos': [mw.FULL_REPO], 'protected_paths': ['.github/', '.sov-qa/', 'packs/'], 'standing_rules': [], 'required_checks': ['ci']}
        commit_path = '/commits/' + mw.HEAD_SHA

        def _make_opener(strip_trailer):
            opener = mw.build_opener(files=['src/app.py'])
            opener.check_runs[mw.HEAD_SHA] = mw.approval_runs()
            original_open = opener.open
            commit_hits = []

            def _open(req, *args, **kwargs):
                url = req.full_url if hasattr(req, 'full_url') else str(req)
                method = req.get_method() if hasattr(req, 'get_method') else 'GET'
                if method == 'GET' and urlparse(url).path.endswith(commit_path):
                    commit_hits.append(url)
                    if strip_trailer:
                        return mw.FakeResponse(200, {'sha': mw.HEAD_SHA, 'commit': {'message': 'Subject\n\nNo author trailer here.\n', 'committer': {'date': '2026-01-02T00:00:00Z'}}})
                return original_open(req, *args, **kwargs)

            opener.open = _open
            return opener, commit_hits

        def _run(opener, **extra):
            runner = mw.FakeMergeRunner()
            review_runs = [r for r in mw.approval_runs() if r.get('name') == mw.REVIEW_CHECK_NAME]
            approvals = mw.extract_approvals_from_check_runs(review_runs, head_sha=mw.HEAD_SHA)
            result = run_merge_job(
                owner=mw.OWNER,
                repo=mw.REPO,
                pr=mw.PR,
                head_sha=mw.HEAD_SHA,
                policy=dict(policy),
                approvals=approvals,
                github_token=mw.TOKEN,
                broker_fetch_fn=mw.FakeBrokerFetcher(mw.broker_records()),
                opener=opener,
                merge_runner=runner,
                now=mw.NOW,
                **extra
            )
            return result, runner

        with self.subTest('positive_control_trailer_and_author_broker_merges'):
            opener, commit_hits = _make_opener(strip_trailer=False)
            result, runner = _run(opener, author_broker_fetch_fn=mw.FakeBrokerFetcher(mw.author_broker_records()))
            self.assertIs(_field(result, 'merged'), True, result)
            self.assertEqual(len(runner.calls), 1)
            self.assertTrue(commit_hits)

        with self.subTest('missing_author_broker_fetch_fn_blocks'):
            opener, commit_hits = _make_opener(strip_trailer=False)
            result, runner = _run(opener)
            self.assertIs(_field(result, 'merged'), False)
            self.assertEqual(_field(result, 'blocked_reason'), 'invalid_attestation')
            self.assertEqual(len(runner.calls), 0)

        with self.subTest('missing_commit_trailer_blocks'):
            opener, commit_hits = _make_opener(strip_trailer=True)
            result, runner = _run(opener, author_broker_fetch_fn=mw.FakeBrokerFetcher(mw.author_broker_records()))
            self.assertTrue(commit_hits)
            self.assertIs(_field(result, 'merged'), False)
            self.assertEqual(_field(result, 'blocked_reason'), 'invalid_attestation')
            self.assertEqual(len(runner.calls), 0)

    def test_review_body_metadata_parsed_only_above_first_blank_line(self):
        import copy

        policy = {"allowed_repos": [mw.FULL_REPO], "protected_paths": [".github/", ".sov-qa/", "packs/"], "standing_rules": [], "required_checks": ["ci"]}
        approvals = [self._entry(mw.CALL_META, "meta", author_family="anthropic"), self._entry(mw.CALL_GOOGLE, "google", author_family="anthropic")]
        broker = self._passing_broker()
        for record in broker.values():
            record.pop("author_family", None)
            self.assertNotIn("author_family", record)

        def _summary_runs(runs):
            hits = []
            for run in runs:
                summary = (run.get("output") or {}).get("summary")
                if isinstance(summary, str) and any(line.startswith("author_family:") for line in summary.split("\n")):
                    hits.append(run)
            return hits

        def _run(runs):
            opener = mw.build_opener(files=['src/app.py'])
            opener.check_runs[mw.HEAD_SHA] = runs

            def runner(cmd, *args, **kwargs):
                runner.calls.append(cmd)
                return subprocess.CompletedProcess(cmd, 0, stdout="9" * 40 + "\n", stderr="")

            runner.calls = []
            result = run_merge_job(
                owner=mw.OWNER,
                repo=mw.REPO,
                pr=mw.PR,
                head_sha=mw.HEAD_SHA,
                policy=policy,
                approvals=copy.deepcopy(approvals),
                github_token=mw.TOKEN,
                broker_fetch_fn=lambda cid: dict(broker[cid]),
                author_broker_fetch_fn=mw.FakeBrokerFetcher(mw.author_broker_records()),
                opener=opener,
                merge_runner=runner,
                now=mw.NOW,
            )
            return result, runner

        spoof_tail = "\n\nFree-form review notes follow.\nhead_sha: " + "0" * 40 + "\nauthor_family: spoofed\n"
        free_form_runs = copy.deepcopy(mw.approval_runs())
        free_hits = _summary_runs(free_form_runs)
        self.assertGreaterEqual(len(free_hits), 1)
        for run in free_hits:
            new_text = run["output"]["summary"].rstrip("\n") + spoof_tail
            self.assertGreater(new_text.index("\nauthor_family: spoofed"), new_text.index("\n\n"))
            self.assertGreater(new_text.index("\nhead_sha: " + "0" * 40), new_text.index("\n\n"))
            run["output"]["summary"] = new_text
        result_a, runner_a = _run(free_form_runs)
        self.assertIs(_field(result_a, "merged"), True)
        self.assertEqual(len(runner_a.calls), 1)

        dup_runs = copy.deepcopy(mw.approval_runs())
        dup_hits = _summary_runs(dup_runs)
        self.assertGreaterEqual(len(dup_hits), 1)
        target = dup_hits[0]
        header_lines = target["output"]["summary"].split("\n")
        idx = next(i for i, line in enumerate(header_lines) if line.startswith("author_family:"))
        header_end = next((i for i, line in enumerate(header_lines) if line.strip() == ""), len(header_lines))
        self.assertLess(idx, header_end)
        header_lines.insert(idx + 1, "author_family: spoofed")
        new_summary = "\n".join(header_lines)
        first_blank = new_summary.find("\n\n")
        if first_blank != -1:
            self.assertLess(new_summary.index("\nauthor_family: spoofed"), first_blank)
        target["output"]["summary"] = new_summary
        result_b, runner_b = _run(dup_runs)
        self.assertIs(_field(result_b, "merged"), False)
        self.assertEqual(_field(result_b, "blocked_reason"), "invalid_attestation")
        self.assertEqual(runner_b.calls, [])


class TestVerifyCiGreen(unittest.TestCase):
    def test_untrusted_app_rejected_and_github_actions_accepted(self):
        bad = [{"id": 1, "name": "ci", "head_sha": mw.HEAD_SHA, "status": "completed", "conclusion": "success", "app": {"id": 99999}}]
        ok, reason = _ok_reason(verify_ci_green(bad, head_sha=mw.HEAD_SHA, required_checks=["ci"]))
        self.assertIs(ok, False)
        self.assertEqual(reason, "required_check_missing_or_not_success")
        good = [{"id": 1, "name": "ci", "head_sha": mw.HEAD_SHA, "status": "completed", "conclusion": "success", "app": {"id": 15368}}]
        ok2, reason2 = _ok_reason(verify_ci_green(good, head_sha=mw.HEAD_SHA, required_checks=["ci"]))
        self.assertIs(ok2, True)
        self.assertEqual(reason2, "checks_green")

    def test_missing_started_at_newer_skipped_run_fails_closed(self):
        older = {
            "id": 10,
            "name": "ci",
            "head_sha": mw.HEAD_SHA,
            "status": "completed",
            "conclusion": "success",
            "started_at": "2026-01-01T00:00:00Z",
            "app": {"id": 15368},
            "check_suite": {"id": 1001},
        }
        skipped_none = {
            "id": 11,
            "name": "ci",
            "head_sha": mw.HEAD_SHA,
            "status": "completed",
            "conclusion": "skipped",
            "started_at": None,
            "app": {"id": 15368},
            "check_suite": {"id": 1001},
        }
        skipped_absent = {k: v for k, v in skipped_none.items() if k != "started_at"}
        skipped_malformed = dict(skipped_none, started_at="2026-01-01")
        for label, skipped in (
            ("started_at_none", skipped_none),
            ("started_at_absent", skipped_absent),
            ("started_at_malformed", skipped_malformed),
        ):
            with self.subTest(label):
                ok, reason = _ok_reason(
                    verify_ci_green([older, skipped], head_sha=mw.HEAD_SHA, required_checks=["ci"])
                )
                self.assertIs(ok, False)
                self.assertEqual(reason, "required_check_missing_or_not_success")
        newer = dict(skipped_none, started_at="2026-01-01T00:01:00Z", conclusion="success")
        ok2, reason2 = _ok_reason(
            verify_ci_green([older, newer], head_sha=mw.HEAD_SHA, required_checks=["ci"])
        )
        self.assertIs(ok2, True)
        self.assertEqual(reason2, "checks_green")

    def test_run_merge_job_fetches_check_runs_with_filter_all_and_blocks_newer_skipped_run(self):
        import json
        from urllib.parse import parse_qs, urlsplit

        check_run_queries = []
        trusted_app = {"id": 15368, "slug": "github-actions", "name": "GitHub Actions"}
        older_success = {
            "id": 101,
            "name": "ci",
            "head_sha": mw.HEAD_SHA,
            "status": "completed",
            "conclusion": "success",
            "started_at": "2026-01-01T00:00:00Z",
            "completed_at": "2026-01-01T00:00:30Z",
            "app": dict(trusted_app),
            "check_suite": {"id": 1001},
            "external_id": "job-ci",
            "run_attempt": 1,
        }
        newer_skipped = {
            "id": 102,
            "name": "ci",
            "head_sha": mw.HEAD_SHA,
            "status": "completed",
            "conclusion": "skipped",
            "started_at": "2026-01-01T00:01:00Z",
            "completed_at": "2026-01-01T00:02:00Z",
            "app": dict(trusted_app),
            "check_suite": {"id": 1001},
            "external_id": "job-ci",
            "run_attempt": 2,
        }
        review_runs = [r for r in mw.approval_runs() if r.get("name") != "ci"]
        self.assertTrue(review_runs)

        class _JsonResponse:
            def __init__(self, payload):
                self._body = json.dumps(payload).encode("utf-8")
                self.status = 200
                self.code = 200
                self.headers = {"Content-Type": "application/json"}

            def read(self, *args, **kwargs):
                return self._body

            def getcode(self):
                return self.status

            def getheader(self, name, default=None):
                return self.headers.get(name, default)

            def info(self):
                return self.headers

            def close(self):
                return None

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

        class _RecordingRunner:
            def __init__(self):
                self.calls = []

            def __call__(self, *args, **kwargs):
                self.calls.append((args, kwargs))
                return {"merged": True}

        opener = mw.build_opener()
        original_open = opener.open
        check_runs_path = f"/commits/{mw.HEAD_SHA}/check-runs"

        def _open(req, *args, **kwargs):
            url = req.full_url if hasattr(req, "full_url") else str(req)
            method = req.get_method() if hasattr(req, "get_method") else "GET"
            parts = urlsplit(url)
            if method == "GET" and parts.path.endswith(check_runs_path):
                query = parts.query
                check_run_queries.append(query)
                if parse_qs(query).get("filter") == ["all"]:
                    runs = [older_success, newer_skipped, *review_runs]
                else:
                    runs = [older_success, *review_runs]
                return _JsonResponse({"total_count": len(runs), "check_runs": runs})
            return original_open(req, *args, **kwargs)

        opener.open = _open
        runner = _RecordingRunner()

        res = run_merge_job(
            owner=mw.OWNER,
            repo=mw.REPO,
            pr=mw.PR,
            head_sha=mw.HEAD_SHA,
            policy={
                "allowed_repos": [mw.FULL_REPO],
                "protected_paths": [".github/", ".sov-qa/", "packs/"],
                "standing_rules": [],
                "required_checks": ["ci"],
            },
            approvals=[
                {
                    "call_id": mw.CALL_META,
                    "verdict": "APPROVE",
                    "head_sha": mw.HEAD_SHA,
                    "family": "meta",
                    "author_family": "anthropic",
                },
                {
                    "call_id": mw.CALL_GOOGLE,
                    "verdict": "APPROVE",
                    "head_sha": mw.HEAD_SHA,
                    "family": "google",
                    "author_family": "anthropic",
                },
            ],
            github_token=mw.TOKEN,
            broker_fetch_fn=mw.FakeBrokerFetcher(mw.broker_records()),
            author_broker_fetch_fn=mw.FakeBrokerFetcher(mw.author_broker_records()),
            opener=opener,
            merge_runner=runner,
            now=mw.NOW,
        )

        self.assertTrue(check_run_queries)
        for query in check_run_queries:
            self.assertEqual(parse_qs(query).get("filter"), ["all"], query)
        self.assertIs(res.get("merged"), False)
        self.assertEqual(res.get("blocked_reason"), "required_check_missing_or_not_success")
        self.assertEqual(runner.calls, [])

    def test_failed_then_succeeded_ci_rerun_passes_under_filter_all(self):
        def _ci_run(run_id, started_at, completed_at, conclusion, run_attempt, app_id=15368):
            return {
                "id": run_id,
                "name": "ci",
                "head_sha": mw.HEAD_SHA,
                "status": "completed",
                "conclusion": conclusion,
                "started_at": started_at,
                "completed_at": completed_at,
                "app": {"id": app_id, "slug": "github-actions" if app_id == 15368 else "untrusted-app"},
                "check_suite": {"id": 1001},
                "external_id": "job-ci",
                "run_attempt": run_attempt,
            }

        def _field(result, name):
            if isinstance(result, dict):
                return result[name]
            return getattr(result, name)

        older_failed = _ci_run(101, "2026-01-01T00:00:00Z", "2026-01-01T00:00:30Z", "failure", 1)
        newer_success = _ci_run(102, "2026-01-01T00:01:00Z", "2026-01-01T00:01:30Z", "success", 2)

        # Unit: trusted rerun supersedes the older trusted failure.
        result = verify_ci_green(
            [older_failed, newer_success],
            head_sha=mw.HEAD_SHA,
            required_checks=["ci"],
        )
        self.assertIs(_field(result, "ok"), True)
        self.assertEqual(_field(result, "reason"), "checks_green")
        self.assertEqual(list(_field(result, "failing")), [])

        # End-to-end: filter=all listing returns BOTH runs plus review runs; merge proceeds.
        opener = mw.build_opener(files=["src/app.py"])
        runner = mw.FakeMergeRunner()
        review_runs = [
            r for r in mw.approval_runs() if r.get("name") == mw.REVIEW_CHECK_NAME
        ]
        listed_runs = [older_failed, newer_success, *review_runs]
        approvals = mw.extract_approvals_from_check_runs(
            review_runs, head_sha=mw.HEAD_SHA
        )
        original_open = opener.open
        saw_filter_all = False

        def _open(req, *args, **kwargs):
            nonlocal saw_filter_all
            url = req.full_url if hasattr(req, "full_url") else str(req)
            method = req.get_method() if hasattr(req, "get_method") else "GET"
            if (
                method == "GET"
                and f"/commits/{mw.HEAD_SHA}/check-runs" in url
                and "filter=all" in url
            ):
                saw_filter_all = True
                return mw.FakeResponse(
                    200, {"total_count": len(listed_runs), "check_runs": listed_runs}
                )
            return original_open(req, *args, **kwargs)

        opener.open = _open
        res = run_merge_job(
            owner=mw.OWNER,
            repo=mw.REPO,
            pr=mw.PR,
            head_sha=mw.HEAD_SHA,
            policy={
                "allowed_repos": [mw.FULL_REPO],
                "protected_paths": [".github/", ".sov-qa/", "packs/"],
                "standing_rules": [],
                "required_checks": ["ci"],
            },
            approvals=approvals,
            github_token=mw.TOKEN,
            broker_fetch_fn=mw.FakeBrokerFetcher(mw.broker_records()),
            author_broker_fetch_fn=mw.FakeBrokerFetcher(mw.author_broker_records()),
            opener=opener,
            merge_runner=runner,
            now=mw.NOW,
        )
        self.assertTrue(saw_filter_all, "expected check-runs request with filter=all")
        self.assertIs(res.get("merged"), True, res)
        self.assertEqual(len(runner.calls), 1)

        # Negative control: an untrusted-app "success" must NOT supersede the trusted failure.
        untrusted_success = _ci_run(103, "2026-01-01T00:01:00Z", "2026-01-01T00:01:30Z", "success", 2, app_id=99999)
        rejected = verify_ci_green(
            [older_failed, untrusted_success],
            head_sha=mw.HEAD_SHA,
            required_checks=["ci"],
        )
        self.assertIs(_field(rejected, "ok"), False)
        self.assertEqual(_field(rejected, "reason"), "checks_failed")

    def test_different_check_suites_do_not_supersede_each_other(self):
        def _ci(run_id, started_at, conclusion, suite_id, external_id='job-ci', completed_at=None, run_attempt=None):
            run = {'id': run_id, 'name': 'ci', 'head_sha': mw.HEAD_SHA, 'status': 'completed', 'conclusion': conclusion, 'started_at': started_at, 'completed_at': completed_at or started_at, 'app': {'id': 15368, 'slug': 'github-actions'}}
            if suite_id is not None:
                run['check_suite'] = {'id': suite_id}
            if external_id is not None:
                run['external_id'] = external_id
            if run_attempt is not None:
                run['run_attempt'] = run_attempt
            return run

        def _verdict(runs):
            return _ok_reason(verify_ci_green(runs, head_sha=mw.HEAD_SHA, required_checks=['ci']))

        with self.subTest('same_suite_rerun_positive_control'):
            ok, reason = _verdict([_ci(10, '2026-01-01T00:00:00Z', 'failure', 1001, external_id='job-ci', completed_at='2026-01-01T00:00:30Z'), _ci(11, '2026-01-01T00:01:00Z', 'success', 1001, external_id='job-ci', completed_at='2026-01-01T00:01:30Z')])
            self.assertIs(ok, True)
            self.assertEqual(reason, 'checks_green')
        with self.subTest('different_suites_blocked'):
            ok, reason = _verdict([_ci(10, '2026-01-01T00:00:00Z', 'failure', 111), _ci(11, '2026-01-01T00:01:00Z', 'success', 222)])
            self.assertIs(ok, False)
            self.assertEqual(reason, 'checks_failed')
        with self.subTest('missing_suite_on_newer_success_blocked'):
            ok, reason = _verdict([_ci(10, '2026-01-01T00:00:00Z', 'failure', 111), _ci(11, '2026-01-01T00:01:00Z', 'success', None)])
            self.assertIs(ok, False)
            self.assertEqual(reason, 'checks_failed')
        with self.subTest('missing_suite_on_older_failure_blocked'):
            ok, reason = _verdict([_ci(10, '2026-01-01T00:00:00Z', 'failure', None), _ci(11, '2026-01-01T00:01:00Z', 'success', 111)])
            self.assertIs(ok, False)
            self.assertEqual(reason, 'checks_failed')

    def test_conflicting_duplicate_run_id_fails_closed_regardless_of_order(self):
        base = {'id': 10, 'name': 'ci', 'head_sha': mw.HEAD_SHA, 'status': 'completed', 'started_at': '2026-01-01T00:00:00Z', 'completed_at': '2026-01-01T00:00:30Z', 'app': {'id': 15368, 'slug': 'github-actions'}, 'check_suite': {'id': 1001}}
        success = dict(base, conclusion='success')
        failure = dict(base, conclusion='failure')
        with self.subTest('single_success_positive_control'):
            ok, reason = _ok_reason(verify_ci_green([dict(success)], head_sha=mw.HEAD_SHA, required_checks=['ci']))
            self.assertIs(ok, True)
            self.assertEqual(reason, 'checks_green')
        for label, runs in (('success_then_failure', [success, failure]), ('failure_then_success', [failure, success])):
            with self.subTest(label):
                ok, reason = _ok_reason(verify_ci_green([dict(r) for r in runs], head_sha=mw.HEAD_SHA, required_checks=['ci']))
                self.assertIs(ok, False)
                self.assertEqual(reason, 'conflicting_check_run_id')
        conflict_cases = (
            ('all_success_differing_started_at', [dict(success), dict(success, started_at='2026-01-01T00:00:05Z')]),
            ('all_success_differing_completed_at', [dict(success), dict(success, completed_at='2026-01-01T00:00:40Z')]),
            ('cross_group_differing_name', [dict(success), dict(success, name='lint')]),
            ('cross_group_differing_suite', [dict(success), dict(success, check_suite={'id': 2002})]),
        )
        for label, runs in conflict_cases:
            with self.subTest(label):
                ok, reason = _ok_reason(verify_ci_green(runs, head_sha=mw.HEAD_SHA, required_checks=['ci']))
                self.assertIs(ok, False)
                self.assertEqual(reason, 'conflicting_check_run_id')
        with self.subTest('identical_duplicates_collapse_positive_control'):
            ok, reason = _ok_reason(verify_ci_green([dict(success), dict(success)], head_sha=mw.HEAD_SHA, required_checks=['ci']))
            self.assertIs(ok, True)
            self.assertEqual(reason, 'checks_green')
        review_base = {'id': 50, 'name': mw.REVIEW_CHECK_NAME, 'head_sha': mw.HEAD_SHA, 'status': 'completed', 'conclusion': 'failure', 'started_at': '2026-01-01T00:00:20Z', 'completed_at': '2026-01-01T00:00:30Z', 'app': {'id': mw.REVIEW_APP_ID}}
        stale_review = dict(review_base, output={'summary': 'head_sha: ' + mw.HEAD_SHA + '\nverdict: REWORK\ncode: ci_not_green\n'})
        rework_review = dict(review_base, output={'summary': 'head_sha: ' + mw.HEAD_SHA + '\nverdict: REWORK\n'})
        newer_green_ci = {'id': 60, 'name': 'ci', 'head_sha': mw.HEAD_SHA, 'status': 'completed', 'conclusion': 'success', 'started_at': '2026-01-01T00:02:00Z', 'completed_at': '2026-01-01T00:02:00Z', 'app': {'id': 15368, 'slug': 'github-actions'}, 'check_suite': {'id': 1001}}
        with self.subTest('conflicting_review_output_summary_positive_control'):
            ok, reason = _ok_reason(verify_ci_green([dict(stale_review), dict(stale_review), dict(newer_green_ci)], head_sha=mw.HEAD_SHA, required_checks=['ci']))
            self.assertIs(ok, True)
            self.assertEqual(reason, 'checks_green')
        for label, runs in (('stale_then_rework', [stale_review, rework_review]), ('rework_then_stale', [rework_review, stale_review])):
            with self.subTest('conflicting_review_output_summary_both_orders', order=label):
                ok, reason = _ok_reason(verify_ci_green([dict(r) for r in runs] + [dict(newer_green_ci)], head_sha=mw.HEAD_SHA, required_checks=['ci']))
                self.assertIs(ok, False)
                self.assertEqual(reason, 'conflicting_check_run_id')
        with self.subTest('check_suites_1000_limit_fails_closed'):
            many = [dict(success, id=i, check_suite={'id': i}) for i in range(1, 1001)]
            ok, reason = _ok_reason(verify_ci_green(many, head_sha=mw.HEAD_SHA, required_checks=['ci']))
            self.assertIs(ok, False)
            self.assertEqual(reason, 'check_suites_truncated')

    def test_distinct_jobs_sharing_name_app_suite_do_not_supersede(self):
        def _job(run_id, started_at, completed_at, conclusion, external_id=None, run_attempt=None):
            run = {'id': run_id, 'name': 'ci', 'head_sha': mw.HEAD_SHA, 'status': 'completed', 'conclusion': conclusion, 'started_at': started_at, 'completed_at': completed_at, 'app': {'id': 15368, 'slug': 'github-actions'}, 'check_suite': {'id': 1001}}
            if external_id is not None:
                run['external_id'] = external_id
            if run_attempt is not None:
                run['run_attempt'] = run_attempt
            return run

        def _verdict(runs):
            return _ok_reason(verify_ci_green(runs, head_sha=mw.HEAD_SHA, required_checks=['ci']))

        with self.subTest('different_external_ids_blocked'):
            ok, reason = _verdict([_job(201, '2026-01-01T00:00:00Z', '2026-01-01T00:00:30Z', 'failure', external_id='job-a'), _job(202, '2026-01-01T00:01:00Z', '2026-01-01T00:01:30Z', 'success', external_id='job-b')])
            self.assertIs(ok, False)
            self.assertEqual(reason, 'checks_failed')
        with self.subTest('missing_external_id_and_run_attempt_blocked'):
            ok, reason = _verdict([_job(201, '2026-01-01T00:00:00Z', '2026-01-01T00:00:30Z', 'failure'), _job(202, '2026-01-01T00:01:00Z', '2026-01-01T00:01:30Z', 'success')])
            self.assertIs(ok, False)
            self.assertEqual(reason, 'checks_failed')
        with self.subTest('same_external_id_overlapping_times_blocked'):
            ok, reason = _verdict([_job(201, '2026-01-01T00:00:00Z', '2026-01-01T00:02:00Z', 'failure', external_id='job-ci'), _job(202, '2026-01-01T00:01:00Z', '2026-01-01T00:03:00Z', 'success', external_id='job-ci')])
            self.assertIs(ok, False)
            self.assertEqual(reason, 'checks_failed')
        with self.subTest('increasing_run_attempt_positive_control'):
            ok, reason = _verdict([_job(201, '2026-01-01T00:00:00Z', '2026-01-01T00:00:30Z', 'failure', external_id='job-ci', run_attempt=1), _job(202, '2026-01-01T00:01:00Z', '2026-01-01T00:01:30Z', 'success', external_id='job-ci', run_attempt=2)])
            self.assertIs(ok, True)
            self.assertEqual(reason, 'checks_green')
        with self.subTest('conflicting_external_id_even_with_increasing_run_attempt'):
            ok, reason = _verdict([_job(201, '2026-01-01T00:00:00Z', '2026-01-01T00:00:30Z', 'failure', external_id='job-a', run_attempt=1), _job(202, '2026-01-01T00:01:00Z', '2026-01-01T00:01:30Z', 'success', external_id='job-b', run_attempt=2)])
            self.assertIs(ok, False)
            self.assertEqual(reason, 'checks_failed')
        with self.subTest('inverted_completed_at_interval_fails_closed', which='newest'):
            ok, reason = _verdict([_job(201, '2026-01-01T00:00:00Z', '2026-01-01T00:00:30Z', 'failure', external_id='job-ci', run_attempt=1), _job(202, '2026-01-01T00:01:00Z', '2026-01-01T00:00:50Z', 'success', external_id='job-ci', run_attempt=2)])
            self.assertIs(ok, False)
            self.assertEqual(reason, 'checks_failed')
        with self.subTest('inverted_completed_at_interval_fails_closed', which='earlier'):
            ok, reason = _verdict([_job(201, '2026-01-01T00:00:40Z', '2026-01-01T00:00:10Z', 'failure', external_id='job-ci', run_attempt=1), _job(202, '2026-01-01T00:01:00Z', '2026-01-01T00:01:30Z', 'success', external_id='job-ci', run_attempt=2)])
            self.assertIs(ok, False)
            self.assertEqual(reason, 'checks_failed')

    def test_stale_ci_not_green_review_superseded_by_newer_green_ci_but_real_rework_blocks(self):
        def _review(summary):
            return {'id': 50, 'name': mw.REVIEW_CHECK_NAME, 'head_sha': mw.HEAD_SHA, 'status': 'completed', 'conclusion': 'failure', 'started_at': '2026-01-01T00:00:20Z', 'completed_at': '2026-01-01T00:00:30Z', 'app': {'id': mw.REVIEW_APP_ID}, 'output': {'summary': summary}}

        def _ci(completed_at):
            return {'id': 60, 'name': 'ci', 'head_sha': mw.HEAD_SHA, 'status': 'completed', 'conclusion': 'success', 'started_at': completed_at, 'completed_at': completed_at, 'app': {'id': 15368, 'slug': 'github-actions'}, 'check_suite': {'id': 1001}}

        stale_review = _review('verdict: REWORK\ncode: ci_not_green\n')
        real_rework = _review('verdict: REWORK\n')
        with self.subTest('stale_ci_not_green_superseded_by_newer_green_ci'):
            ok, reason = _ok_reason(verify_ci_green([stale_review, _ci('2026-01-01T00:02:00Z')], head_sha=mw.HEAD_SHA, required_checks=['ci']))
            self.assertIs(ok, True)
            self.assertEqual(reason, 'checks_green')
        with self.subTest('ci_not_green_with_only_older_ci_blocks'):
            ok, reason = _ok_reason(verify_ci_green([stale_review, _ci('2026-01-01T00:00:10Z')], head_sha=mw.HEAD_SHA, required_checks=['ci']))
            self.assertIs(ok, False)
            self.assertEqual(reason, 'checks_failed')
        with self.subTest('real_rework_blocks_despite_newer_green_ci'):
            ok, reason = _ok_reason(verify_ci_green([real_rework, _ci('2026-01-01T00:02:00Z')], head_sha=mw.HEAD_SHA, required_checks=['ci']))
            self.assertIs(ok, False)
            self.assertEqual(reason, 'checks_failed')

    def test_fenced_and_quoted_approve_verdict_rejected(self):
        from sov_qa.merge_job import extract_canonical_approve_verdict

        def _rows(text):
            att = {'id': mw.CALL_META, 'call_id': mw.CALL_META, 'head_sha': mw.HEAD_SHA, 'verdict': None, 'state': 'done', 'output': text, 'response': text, 'text': text, 'content': text}
            call_row = dict(att)
            call_row['answer'] = text
            return att, call_row

        fenced_only = 'Review summary.\n\n```\nVERDICT: APPROVE\n```\n\nThe change still has defects; rework is required before merge.\n'
        quoted_only = 'Review notes.\n\n> VERDICT: APPROVE\n\nHowever the change needs rework before it can merge.\n'
        real_approve = 'Example of the expected format:\n\n```\nVERDICT: APPROVE\n```\n\nAll findings are resolved.\n\nVERDICT: APPROVE\n'
        for label, text in (('fenced_code_block', fenced_only), ('markdown_blockquote', quoted_only)):
            with self.subTest(label):
                att, call_row = _rows(text)
                with self.assertRaises(ValueError):
                    extract_canonical_approve_verdict(att, call_row, mw.CALL_META)
        with self.subTest('outside_fence_approve_positive_control'):
            att, call_row = _rows(real_approve)
            self.assertEqual(extract_canonical_approve_verdict(att, call_row, mw.CALL_META), 'APPROVE')


class TestOptInLabelFinalSnapshot(unittest.TestCase):
    def _reconcile(self, drop_label_from_read=None):
        import importlib
        import inspect
        import json
        from urllib.parse import parse_qs, urlsplit

        merge_watcher = importlib.import_module('sov_qa.merge_watcher')
        opener = mw.build_opener(files=['src/app.py'])
        original_open = opener.open
        pr_reads = []
        list_reads = []
        found_in_list = []

        def _label_name(label):
            return label.get('name') if isinstance(label, dict) else label

        def _set_label(obj, present):
            labels = [l for l in (obj.get('labels') or []) if _label_name(l) != mw.AUTO_LABEL]
            if present:
                labels.append({'name': mw.AUTO_LABEL})
            obj['labels'] = labels
            return obj

        def _open(req, *args, **kwargs):
            url = req.full_url if hasattr(req, 'full_url') else str(req)
            method = req.get_method() if hasattr(req, 'get_method') else 'GET'
            parts = urlsplit(url)
            if method == 'GET' and parts.path.endswith('/pulls') and parse_qs(parts.query).get('state') == ['open']:
                payload = json.loads(original_open(req, *args, **kwargs).read())
                list_reads.append(url)
                for item in payload:
                    if item.get('number') == mw.PR:
                        found_in_list.append(item.get('number'))
                        _set_label(item, True)
                return mw.FakeResponse(200, payload)
            if method == 'GET' and parts.path.endswith('/pulls/' + str(mw.PR)):
                payload = json.loads(original_open(req, *args, **kwargs).read())
                index = len(pr_reads)
                pr_reads.append(url)
                present = drop_label_from_read is None or index < drop_label_from_read
                return mw.FakeResponse(200, _set_label(payload, present))
            return original_open(req, *args, **kwargs)

        opener.open = _open
        runner = mw.FakeMergeRunner()
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        state_path = Path(td.name) / 'state.json'
        candidate = {
            'owner': mw.OWNER,
            'repos': [mw.REPO],
            'state_path': state_path,
            'policy': {'allowed_repos': [mw.FULL_REPO], 'protected_paths': ['.github/', '.sov-qa/', 'packs/'], 'standing_rules': [], 'required_checks': ['ci']},
            'github_token': mw.TOKEN,
            'broker_fetch_fn': mw.FakeBrokerFetcher(mw.broker_records()),
            'author_broker_fetch_fn': mw.FakeBrokerFetcher(mw.author_broker_records()),
            'opener': opener,
            'merge_runner': runner,
            'now': mw.NOW,
        }
        params = inspect.signature(merge_watcher.reconcile_merge_queue).parameters
        if not any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()):
            candidate = {k: v for k, v in candidate.items() if k in params}
        result = merge_watcher.reconcile_merge_queue(**candidate)
        return result, runner, pr_reads, list_reads, found_in_list

    def test_opt_in_label_removed_before_final_snapshot_blocks_merge(self):
        import json

        control, control_runner, control_reads, control_lists, control_found = self._reconcile()
        self.assertTrue(control_lists)
        self.assertTrue(control_found)
        self.assertGreaterEqual(len(control_reads), 2)
        self.assertEqual(len(control_runner.calls), 1, control)
        final_index = len(control_reads) - 1
        result, runner, reads, lists, found = self._reconcile(drop_label_from_read=final_index)
        self.assertTrue(lists)
        self.assertTrue(found)
        self.assertEqual(len(reads), len(control_reads))
        self.assertEqual(runner.calls, [])
        self.assertEqual(result['merged'], [])
        self.assertIn('required_label_missing', json.dumps(result, default=str))

    def test_pre_merge_stale_ci_transition_blocks_merge(self):
        check_runs_marker = '/commits/' + mw.HEAD_SHA + '/check-runs'

        def _run(transition):
            opener = mw.build_opener(files=['src/app.py'])
            orig_open = opener.open
            state = {'check_reads': 0, 'pull_bodies': []}

            def wrapped_open(req, *args, **kwargs):
                url = req.full_url if hasattr(req, 'full_url') else str(req)
                resp = orig_open(req, *args, **kwargs)
                if check_runs_marker not in url:
                    return resp
                state['check_reads'] += 1
                if not transition or state['check_reads'] < 2:
                    return resp
                data = _load_json_resp(resp)
                runs = data.get('check_runs', []) if isinstance(data, dict) else data
                for run in runs:
                    if isinstance(run, dict) and run.get('name') == 'ci':
                        run['status'] = 'in_progress'
                        run['conclusion'] = None
                        run['completed_at'] = None
                return _JsonResp(data, headers=getattr(resp, 'headers', None))

            opener.open = wrapped_open
            runner = mw.FakeMergeRunner()
            policy = {
                'allowed_repos': [mw.FULL_REPO],
                'protected_paths': ['.github/', '.sov-qa/', 'packs/'],
                'standing_rules': [],
                'required_checks': ['ci'],
            }
            approvals = [
                {'call_id': mw.CALL_META, 'verdict': 'APPROVE', 'head_sha': mw.HEAD_SHA, 'family': 'meta', 'author_family': 'anthropic'},
                {'call_id': mw.CALL_GOOGLE, 'verdict': 'APPROVE', 'head_sha': mw.HEAD_SHA, 'family': 'google', 'author_family': 'anthropic'},
            ]
            res = run_merge_job(
                owner=mw.OWNER,
                repo=mw.REPO,
                pr=mw.PR,
                head_sha=mw.HEAD_SHA,
                policy=policy,
                approvals=approvals,
                github_token=mw.TOKEN,
                broker_fetch_fn=mw.FakeBrokerFetcher(mw.broker_records()),
                author_broker_fetch_fn=mw.FakeBrokerFetcher(mw.author_broker_records()),
                opener=opener,
                merge_runner=runner,
                now=mw.NOW,
            )
            return res, runner, state

        control, control_runner, control_state = _run(False)
        self.assertIs(control.get('merged'), True, control)
        self.assertEqual(len(control_runner.calls), 1)
        self.assertGreaterEqual(control_state['check_reads'], 2, control_state)
        res, runner, state = _run(True)
        self.assertGreaterEqual(state['check_reads'], 2, state)
        self.assertIs(res.get('merged'), False, res)
        self.assertEqual(res.get('blocked_reason'), 'checks_pending', res)
        self.assertEqual(runner.calls, [])

    def test_hold_created_mid_reconcile_stops_second_candidate(self):
        import copy
        import functools
        import importlib
        import inspect
        import os
        import re
        import shutil
        import tempfile
        import urllib.request
        from unittest import mock
        from urllib.parse import urlsplit

        merge_watcher = importlib.import_module('sov_qa.merge_watcher')
        original_reconcile = merge_watcher.reconcile_merge_queue
        self.assertIn('hold_path', inspect.signature(original_reconcile).parameters)
        first = int(mw.PR)
        second = first + 1
        number_re = re.compile(r'/(pulls|issues)/(\d+)(?:/|$)')

        def _clone_items(items):
            clones = []
            for item in items:
                if isinstance(item, dict) and item.get('number') == first:
                    clone = copy.deepcopy(item)
                    clone['number'] = second
                    clones.append(clone)
            return list(items) + clones

        def _run(create_hold):
            hold_dir = tempfile.mkdtemp()
            self.addCleanup(shutil.rmtree, hold_dir, True)
            hold_path = os.path.join(hold_dir, 'merge.hold')
            state = {'runs': 0, 'last_pr': None, 'merged_pr': None, 'events': []}

            @functools.wraps(original_reconcile)
            def wrapper(**kwargs):
                opener = kwargs['opener']
                inner_open = opener.open

                def open2(req, *args, **kw):
                    url = req.full_url if hasattr(req, 'full_url') else str(req)
                    path = urlsplit(url).path
                    match = number_re.search(path)
                    if match:
                        num = int(match.group(2))
                        state['events'].append((num, state['runs']))
                        state['last_pr'] = num
                        if num == second:
                            new_url = url.replace('/%s/%d' % (match.group(1), second), '/%s/%d' % (match.group(1), first), 1)
                            if isinstance(req, str):
                                req = new_url
                            else:
                                req = urllib.request.Request(new_url, data=getattr(req, 'data', None), headers=dict(req.header_items()), method=req.get_method())
                            resp = inner_open(req, *args, **kw)
                            data = _load_json_resp(resp)
                            if isinstance(data, dict) and data.get('number') == first:
                                data['number'] = second
                            return _JsonResp(data, headers=getattr(resp, 'headers', None))
                        return inner_open(req, *args, **kw)
                    resp = inner_open(req, *args, **kw)
                    if path.endswith('/pulls') or path.endswith('/issues') or path.endswith('/search/issues'):
                        data = _load_json_resp(resp)
                        if isinstance(data, list):
                            data = _clone_items(data)
                        elif isinstance(data, dict) and isinstance(data.get('items'), list):
                            data['items'] = _clone_items(data['items'])
                            if 'total_count' in data:
                                data['total_count'] = len(data['items'])
                        return _JsonResp(data, headers=getattr(resp, 'headers', None))
                    return resp

                opener.open = open2
                runner = kwargs['merge_runner']

                def runner2(*args, **kw):
                    out = runner(*args, **kw)
                    state['runs'] += 1
                    if state['merged_pr'] is None:
                        state['merged_pr'] = state['last_pr']
                    if create_hold and not os.path.exists(hold_path):
                        with open(hold_path, 'w', encoding='utf-8') as fh:
                            fh.write('hold\n')
                    return out

                kwargs['merge_runner'] = runner2
                kwargs['hold_path'] = hold_path
                return original_reconcile(**kwargs)

            with mock.patch.object(merge_watcher, 'reconcile_merge_queue', wrapper):
                result, runner = self._reconcile()[:2]
            return result, runner, state, hold_path

        # Positive control: no hold -> the other candidate IS still evaluated after the first merge.
        control, control_runner, control_state, control_hold = _run(False)
        self.assertGreaterEqual(len(control_runner.calls), 1, control)
        self.assertFalse(os.path.exists(control_hold))
        control_merged = control_state['merged_pr']
        self.assertIn(control_merged, (first, second))
        self.assertTrue(
            any(num != control_merged and runs >= 1 for num, runs in control_state['events']),
            control_state['events'],
        )
        self.assertIsNot(control.get('held'), True)

        # Negative: hold appears while merging candidate 1 -> candidate 2 is never dispatched.
        result, runner, state, hold_path = _run(True)
        self.assertTrue(os.path.exists(hold_path))
        self.assertEqual(len(runner.calls), 1, result)
        merged = state['merged_pr']
        self.assertIn(merged, (first, second))
        after_merge = [num for num, runs in state['events'] if runs >= 1 and num != merged]
        self.assertEqual(after_merge, [], state['events'])
        self.assertIs(result.get('held'), True, result)


class TestMergeBaseSnapshot(unittest.TestCase):
    def test_base_sha_mutation_while_head_fixed_blocks_merge(self):
        opener = mw.build_opener()
        orig_open = opener.open
        state = {"pulls": 0, "files": False}
        pull_marker = "/pulls/" + str(mw.PR)
        def wrapped_open(req, timeout=None):
            url = req.full_url if hasattr(req, "full_url") else str(req)
            is_files = "/files" in url
            is_pull = pull_marker in url and not is_files
            resp = orig_open(req)
            if is_files:
                state["files"] = True
                return resp
            if not is_pull:
                return resp
            state["pulls"] += 1
            body = resp.read()
            data = json.loads(body)
            if isinstance(data, dict):
                base = data.get("base")
                if not isinstance(base, dict):
                    base = {}
                    data["base"] = base
                if state["pulls"] > 1 and state["files"]:
                    base["sha"] = "c" * 40
                else:
                    base["sha"] = mw.OTHER_SHA
                head = data.get("head")
                if isinstance(head, dict):
                    head["sha"] = mw.HEAD_SHA
            out = io.BytesIO(json.dumps(data).encode("utf-8"))
            out.status = getattr(resp, "status", 200)
            out.code = getattr(resp, "status", 200)
            out.headers = getattr(resp, "headers", {})
            return out
        opener.open = wrapped_open
        approvals = [{"call_id": mw.CALL_META, "verdict": "APPROVE", "head_sha": mw.HEAD_SHA, "family": "meta", "author_family": "anthropic"}, {"call_id": mw.CALL_GOOGLE, "verdict": "APPROVE", "head_sha": mw.HEAD_SHA, "family": "google", "author_family": "anthropic"}]
        broker_data = {
            mw.CALL_META: {"ok": True, "verdict": "APPROVE", "id": mw.CALL_META, "call_id": mw.CALL_META, "state": "done", "target_repo": mw.FULL_REPO, "head_sha": mw.HEAD_SHA, "review_tier": "top", "family": "meta", "author_family": "anthropic"},
            mw.CALL_GOOGLE: {"ok": True, "verdict": "APPROVE", "id": mw.CALL_GOOGLE, "call_id": mw.CALL_GOOGLE, "state": "done", "target_repo": mw.FULL_REPO, "head_sha": mw.HEAD_SHA, "review_tier": "top", "family": "google", "author_family": "anthropic"},
        }
        def fetch(cid):
            return dict(broker_data[cid])
        runner = mw.FakeMergeRunner()
        job_result = run_merge_job(owner=mw.OWNER, repo=mw.REPO, pr=mw.PR, head_sha=mw.HEAD_SHA, policy={"allowed_repos": [mw.FULL_REPO], "protected_paths": [], "standing_rules": [], "required_checks": ["ci"]}, approvals=approvals, github_token=mw.TOKEN, broker_fetch_fn=fetch, author_broker_fetch_fn=mw.FakeBrokerFetcher(mw.author_broker_records()), opener=opener, merge_runner=runner, now=mw.NOW)
        self.assertIs(job_result.get("merged"), False)
        self.assertEqual(job_result.get("blocked_reason"), "base_sha_mismatch")
        self.assertEqual(runner.calls, [])

    def test_base_sha_mutation_on_final_read_blocks_merge(self):
        opener = mw.build_opener()
        orig_open = opener.open
        state = {"pulls": 0}
        pull_marker = "/pulls/" + str(mw.PR)
        def wrapped_open(req, timeout=None):
            url = req.full_url if hasattr(req, "full_url") else str(req)
            is_files = "/files" in url
            is_pull = pull_marker in url and not is_files
            resp = orig_open(req)
            if not is_pull:
                return resp
            state["pulls"] += 1
            body = resp.read()
            data = json.loads(body)
            if isinstance(data, dict):
                base = data.get("base")
                if not isinstance(base, dict):
                    base = {}
                    data["base"] = base
                if state["pulls"] == 3:
                    base["sha"] = "c" * 40
                else:
                    base["sha"] = mw.OTHER_SHA
                base["ref"] = "main"
                data["changed_files"] = 1
                head = data.get("head")
                if isinstance(head, dict):
                    head["sha"] = mw.HEAD_SHA
            out = io.BytesIO(json.dumps(data).encode("utf-8"))
            out.status = getattr(resp, "status", 200)
            out.code = getattr(resp, "status", 200)
            out.headers = getattr(resp, "headers", {})
            return out
        opener.open = wrapped_open
        approvals = [{"call_id": mw.CALL_META, "verdict": "APPROVE", "head_sha": mw.HEAD_SHA, "family": "meta", "author_family": "anthropic"}, {"call_id": mw.CALL_GOOGLE, "verdict": "APPROVE", "head_sha": mw.HEAD_SHA, "family": "google", "author_family": "anthropic"}]
        broker_data = {
            mw.CALL_META: {"ok": True, "verdict": "APPROVE", "id": mw.CALL_META, "call_id": mw.CALL_META, "state": "done", "target_repo": mw.FULL_REPO, "head_sha": mw.HEAD_SHA, "review_tier": "top", "family": "meta", "author_family": "anthropic"},
            mw.CALL_GOOGLE: {"ok": True, "verdict": "APPROVE", "id": mw.CALL_GOOGLE, "call_id": mw.CALL_GOOGLE, "state": "done", "target_repo": mw.FULL_REPO, "head_sha": mw.HEAD_SHA, "review_tier": "top", "family": "google", "author_family": "anthropic"},
        }
        def fetch(cid):
            return dict(broker_data[cid])
        runner = mw.FakeMergeRunner()
        job_result = run_merge_job(owner=mw.OWNER, repo=mw.REPO, pr=mw.PR, head_sha=mw.HEAD_SHA, policy={"allowed_repos": [mw.FULL_REPO], "protected_paths": [], "standing_rules": [], "required_checks": ["ci"]}, approvals=approvals, github_token=mw.TOKEN, broker_fetch_fn=fetch, author_broker_fetch_fn=mw.FakeBrokerFetcher(mw.author_broker_records()), opener=opener, merge_runner=runner, now=mw.NOW)
        self.assertIs(job_result.get("merged"), False)
        self.assertEqual(job_result.get("blocked_reason"), "base_sha_mismatch")
        self.assertEqual(runner.calls, [])

    def test_compare_mismatch_blocks_even_when_all_three_pr_reads_agree(self):
        opener = mw.build_opener()
        if isinstance(getattr(opener, 'files', None), dict):
            opener.files[mw.PR] = ['src/app.py']
        orig_open = opener.open
        state = {'pulls': 0}
        pull_marker = '/pulls/' + str(mw.PR)
        def wrapped_open(req, timeout=None):
            url = req.full_url if hasattr(req, 'full_url') else str(req)
            if '/compare/' in url:
                compare_data = {'files': [{'filename': '.github/workflows/ci.yml'}]}
                out_compare = io.BytesIO(json.dumps(compare_data).encode('utf-8'))
                out_compare.status = 200
                out_compare.code = 200
                out_compare.headers = {}
                return out_compare
            is_files = '/files' in url
            is_pull = pull_marker in url and not is_files
            resp = orig_open(req)
            if not is_pull:
                return resp
            state['pulls'] += 1
            body = resp.read()
            data = json.loads(body)
            if isinstance(data, dict):
                base = data.get('base')
                if not isinstance(base, dict):
                    base = {}
                    data['base'] = base
                base['sha'] = mw.OTHER_SHA
                base['ref'] = 'main'
                data['changed_files'] = 1
                head = data.get('head')
                if isinstance(head, dict):
                    head['sha'] = mw.HEAD_SHA
            out = io.BytesIO(json.dumps(data).encode('utf-8'))
            out.status = getattr(resp, 'status', 200)
            out.code = getattr(resp, 'status', 200)
            out.headers = getattr(resp, 'headers', {})
            return out
        opener.open = wrapped_open
        approvals = [{'call_id': mw.CALL_META, 'verdict': 'APPROVE', 'head_sha': mw.HEAD_SHA, 'family': 'meta', 'author_family': 'anthropic'}, {'call_id': mw.CALL_GOOGLE, 'verdict': 'APPROVE', 'head_sha': mw.HEAD_SHA, 'family': 'google', 'author_family': 'anthropic'}]
        broker_data = {mw.CALL_META: {'ok': True, 'verdict': 'APPROVE', 'id': mw.CALL_META, 'call_id': mw.CALL_META, 'state': 'done', 'target_repo': mw.FULL_REPO, 'head_sha': mw.HEAD_SHA, 'review_tier': 'top', 'family': 'meta', 'author_family': 'anthropic'}, mw.CALL_GOOGLE: {'ok': True, 'verdict': 'APPROVE', 'id': mw.CALL_GOOGLE, 'call_id': mw.CALL_GOOGLE, 'state': 'done', 'target_repo': mw.FULL_REPO, 'head_sha': mw.HEAD_SHA, 'review_tier': 'top', 'family': 'google', 'author_family': 'anthropic'}}
        def fetch(cid):
            return dict(broker_data[cid])
        runner = mw.FakeMergeRunner()
        job_result = run_merge_job(owner=mw.OWNER, repo=mw.REPO, pr=mw.PR, head_sha=mw.HEAD_SHA, policy={'allowed_repos': [mw.FULL_REPO], 'protected_paths': [], 'standing_rules': [], 'required_checks': ['ci']}, approvals=approvals, github_token=mw.TOKEN, broker_fetch_fn=fetch, author_broker_fetch_fn=mw.FakeBrokerFetcher(mw.author_broker_records()), opener=opener, merge_runner=runner, now=mw.NOW)
        self.assertIs(job_result.get('merged'), False)
        self.assertEqual(job_result.get('blocked_reason'), 'pr_files_compare_mismatch')
        self.assertEqual(runner.calls, [])

    def test_non_main_base_ref_blocked_by_default_and_allowed_by_policy(self):
        def make_opener():
            opener = mw.build_opener()
            orig_open = opener.open
            pull_marker = "/pulls/" + str(mw.PR)
            def wrapped_open(req, timeout=None):
                url = req.full_url if hasattr(req, "full_url") else str(req)
                is_files = "/files" in url
                is_pull = pull_marker in url and not is_files
                resp = orig_open(req)
                if not is_pull:
                    return resp
                body = resp.read()
                data = json.loads(body)
                if isinstance(data, dict):
                    base = data.get("base")
                    if not isinstance(base, dict):
                        base = {}
                        data["base"] = base
                    base["sha"] = mw.OTHER_SHA
                    base["ref"] = "release"
                    data["changed_files"] = 1
                    head = data.get("head")
                    if isinstance(head, dict):
                        head["sha"] = mw.HEAD_SHA
                out = io.BytesIO(json.dumps(data).encode("utf-8"))
                out.status = getattr(resp, "status", 200)
                out.code = getattr(resp, "status", 200)
                out.headers = getattr(resp, "headers", {})
                return out
            opener.open = wrapped_open
            return opener
        approvals = [{"call_id": mw.CALL_META, "verdict": "APPROVE", "head_sha": mw.HEAD_SHA, "family": "meta", "author_family": "anthropic"}, {"call_id": mw.CALL_GOOGLE, "verdict": "APPROVE", "head_sha": mw.HEAD_SHA, "family": "google", "author_family": "anthropic"}]
        broker_data = {
            mw.CALL_META: {"ok": True, "verdict": "APPROVE", "id": mw.CALL_META, "call_id": mw.CALL_META, "state": "done", "target_repo": mw.FULL_REPO, "head_sha": mw.HEAD_SHA, "review_tier": "top", "family": "meta", "author_family": "anthropic"},
            mw.CALL_GOOGLE: {"ok": True, "verdict": "APPROVE", "id": mw.CALL_GOOGLE, "call_id": mw.CALL_GOOGLE, "state": "done", "target_repo": mw.FULL_REPO, "head_sha": mw.HEAD_SHA, "review_tier": "top", "family": "google", "author_family": "anthropic"},
        }
        def fetch(cid):
            return dict(broker_data[cid])
        runner = mw.FakeMergeRunner()
        blocked_result = run_merge_job(owner=mw.OWNER, repo=mw.REPO, pr=mw.PR, head_sha=mw.HEAD_SHA, policy={"allowed_repos": [mw.FULL_REPO], "protected_paths": [], "standing_rules": [], "required_checks": ["ci"]}, approvals=approvals, github_token=mw.TOKEN, broker_fetch_fn=fetch, author_broker_fetch_fn=mw.FakeBrokerFetcher(mw.author_broker_records()), opener=make_opener(), merge_runner=runner, now=mw.NOW)
        self.assertIs(blocked_result.get("merged"), False)
        self.assertEqual(blocked_result.get("blocked_reason"), "base_branch_not_allowed")
        self.assertEqual(runner.calls, [])
        runner = mw.FakeMergeRunner()
        allowed_result = run_merge_job(owner=mw.OWNER, repo=mw.REPO, pr=mw.PR, head_sha=mw.HEAD_SHA, policy={"allowed_repos": [mw.FULL_REPO], "protected_paths": [], "standing_rules": [], "required_checks": ["ci"], "allowed_base_branches": ["release"]}, approvals=approvals, github_token=mw.TOKEN, broker_fetch_fn=fetch, author_broker_fetch_fn=mw.FakeBrokerFetcher(mw.author_broker_records()), opener=make_opener(), merge_runner=runner, now=mw.NOW)
        self.assertIs(allowed_result.get("merged"), True)
        self.assertEqual(allowed_result.get("base_ref"), "release")
        self.assertEqual(allowed_result.get("base_sha"), mw.OTHER_SHA)
        self.assertEqual(runner.calls[0][-3:], [mw.REPO, str(mw.PR), mw.HEAD_SHA])

    def test_missing_base_ref_or_changed_files_blocked_on_all_three_reads(self):
        approvals = [{"call_id": mw.CALL_META, "verdict": "APPROVE", "head_sha": mw.HEAD_SHA, "family": "meta", "author_family": "anthropic"}, {"call_id": mw.CALL_GOOGLE, "verdict": "APPROVE", "head_sha": mw.HEAD_SHA, "family": "google", "author_family": "anthropic"}]
        broker_data = {
            mw.CALL_META: {"ok": True, "verdict": "APPROVE", "id": mw.CALL_META, "call_id": mw.CALL_META, "state": "done", "target_repo": mw.FULL_REPO, "head_sha": mw.HEAD_SHA, "review_tier": "top", "family": "meta", "author_family": "anthropic"},
            mw.CALL_GOOGLE: {"ok": True, "verdict": "APPROVE", "id": mw.CALL_GOOGLE, "call_id": mw.CALL_GOOGLE, "state": "done", "target_repo": mw.FULL_REPO, "head_sha": mw.HEAD_SHA, "review_tier": "top", "family": "google", "author_family": "anthropic"},
        }
        def fetch(cid):
            return dict(broker_data[cid])
        for read_index in (1, 2, 3):
            for missing_field in ("base_ref", "changed_files"):
                with self.subTest(read_index=read_index, missing_field=missing_field):
                    opener = mw.build_opener()
                    orig_open = opener.open
                    state = {"pulls": 0}
                    pull_marker = "/pulls/" + str(mw.PR)
                    def wrapped_open(req, timeout=None, _orig=orig_open, _state=state, _index=read_index, _field=missing_field):
                        url = req.full_url if hasattr(req, "full_url") else str(req)
                        is_files = "/files" in url
                        is_pull = pull_marker in url and not is_files
                        resp = _orig(req)
                        if not is_pull:
                            return resp
                        _state["pulls"] += 1
                        body = resp.read()
                        data = json.loads(body)
                        if isinstance(data, dict):
                            base = data.get("base")
                            if not isinstance(base, dict):
                                base = {}
                                data["base"] = base
                            base["sha"] = mw.OTHER_SHA
                            base["ref"] = "main"
                            data["changed_files"] = 1
                            head = data.get("head")
                            if isinstance(head, dict):
                                head["sha"] = mw.HEAD_SHA
                            if _state["pulls"] == _index:
                                if _field == "base_ref":
                                    base.pop("ref", None)
                                else:
                                    data.pop("changed_files", None)
                        out = io.BytesIO(json.dumps(data).encode("utf-8"))
                        out.status = getattr(resp, "status", 200)
                        out.code = getattr(resp, "status", 200)
                        out.headers = getattr(resp, "headers", {})
                        return out
                    opener.open = wrapped_open
                    runner = mw.FakeMergeRunner()
                    job_result = run_merge_job(owner=mw.OWNER, repo=mw.REPO, pr=mw.PR, head_sha=mw.HEAD_SHA, policy={"allowed_repos": [mw.FULL_REPO], "protected_paths": [], "standing_rules": [], "required_checks": ["ci"]}, approvals=approvals, github_token=mw.TOKEN, broker_fetch_fn=fetch, author_broker_fetch_fn=mw.FakeBrokerFetcher(mw.author_broker_records()), opener=opener, merge_runner=runner, now=mw.NOW)
                    self.assertIs(job_result.get("merged"), False)
                    expected_blocked_reason = {
                        (1, "base_ref"): "invalid_pr_response",
                        (1, "changed_files"): "invalid_pr_response",
                        (2, "base_ref"): "base_sha_mismatch",
                        (3, "base_ref"): "base_sha_mismatch",
                        (2, "changed_files"): "incomplete_changed_files",
                        (3, "changed_files"): "incomplete_changed_files",
                    }[(read_index, missing_field)]
                    self.assertEqual(job_result.get("blocked_reason"), expected_blocked_reason)
                    self.assertEqual(runner.calls, [])

    def _run_watcher_with_head_mutation(self, mutate_head):
        import re
        from urllib.parse import urlparse
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        state_path = Path(td.name) / "state.json"
        opener = mw.build_opener()
        original_open = opener.open
        detail_reads = {"count": 0}
        detail_path = re.compile(r"/pulls/" + re.escape(str(mw.PR)) + r"$")

        def wrapped_open(req, timeout=None):
            resp = original_open(req, timeout)
            url = getattr(req, "full_url", req)
            method = req.get_method() if hasattr(req, "get_method") else "GET"
            if method != "GET" or not detail_path.search(urlparse(url).path):
                return resp
            detail_reads["count"] += 1
            raw = resp.read()
            if isinstance(raw, bytes):
                raw = raw.decode("utf-8")
            data = json.loads(raw)
            head = data.get("head")
            if not isinstance(head, dict):
                head = {}
                data["head"] = head
            head["ref"] = "feature"
            mutate_head(detail_reads["count"], head)
            out = io.BytesIO(json.dumps(data).encode("utf-8"))
            out.status = getattr(resp, "status", 200)
            out.code = getattr(resp, "status", 200)
            out.headers = getattr(resp, "headers", {})
            return out

        opener.open = wrapped_open
        runner = mw.FakeMergeRunner()
        job_results = []

        def recording_merge_job(**kwargs):
            job_result = run_merge_job(**kwargs)
            job_results.append(job_result)
            return job_result

        mw.call_reconcile(opener, state_path, merge_runner=runner, merge_job_fn=recording_merge_job)
        return job_results, runner, detail_reads["count"]

    def test_missing_blank_or_non_string_head_ref_blocks_fail_closed(self):
        def _drop_ref(read_index, head):
            head.pop("ref", None)

        def _set_ref(value):
            def _mutate(read_index, head):
                head["ref"] = value
            return _mutate

        cases = (("missing", _drop_ref), ("empty", _set_ref("")), ("blank", _set_ref("   ")), ("none", _set_ref(None)), ("int", _set_ref(123)), ("list", _set_ref(["feature"])))
        for label, mutate in cases:
            with self.subTest(head_ref=label):
                job_results, runner, detail_reads = self._run_watcher_with_head_mutation(mutate)
                self.assertGreaterEqual(detail_reads, 1)
                self.assertEqual(len(job_results), 1)
                self.assertIs(job_results[0].get("merged"), False)
                self.assertEqual(job_results[0].get("blocked_reason"), "invalid_pr_response")
                self.assertEqual(runner.calls, [])

    def test_head_ref_changed_between_snapshots_blocks_fail_closed(self):
        for first_changed_read in (2, 3):
            with self.subTest(first_changed_read=first_changed_read):
                def _swap_ref(read_index, head, _first=first_changed_read):
                    if read_index >= _first:
                        head["ref"] = "feature-swapped"
                job_results, runner, detail_reads = self._run_watcher_with_head_mutation(_swap_ref)
                self.assertGreaterEqual(detail_reads, first_changed_read)
                self.assertEqual(len(job_results), 1)
                self.assertIs(job_results[0].get("merged"), False)
                self.assertEqual(job_results[0].get("blocked_reason"), "head_ref_mismatch")
                self.assertEqual(runner.calls, [])


class TestRedGreenGate(unittest.TestCase):
    def _run_app_signature_gate(self, base_src, head_src, test_name, test_lines):
        import subprocess
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        repo = Path(td.name)
        _git(repo, "init")
        (repo / "app.py").write_text(base_src, encoding="utf-8")
        (repo / "tests").mkdir()
        (repo / "tests" / "__init__.py").write_text("", encoding="utf-8")
        _git_commit(repo, "base")
        (repo / "app.py").write_text(head_src, encoding="utf-8")
        rel = "tests/" + test_name + ".py"
        (repo / rel).write_text("\n".join(test_lines), encoding="utf-8")
        _git_commit(repo, "head")
        head_run = subprocess.run([sys.executable, "-m", "unittest", rel], cwd=str(repo), capture_output=True, text=True)
        result = run_red_green_gate(repo, "HEAD~1", [sys.executable, "-m", "unittest", rel], test_files=[rel], allow_dirty=True)
        self._last_gate_result = result
        ok = _field(result, "ok") if not isinstance(result, (tuple, list)) else result[0]
        return ok, head_run

    def test_unbound_attribute_chained_method_call_still_failing_on_head_rejected(self):
        base_src = "class Client:\n    def save(self):\n        return 1\n"
        head_src = "class Client:\n    def save(self, flag=False):\n        return 1\n"
        unbound_cases = (("test_unbound_save_kwarg", "app.Client.save(flag=True)"), ("test_unbound_save_noargs", "app.Client.save()"))
        for test_name, call in unbound_cases:
            with self.subTest(call=call):
                lines = ["import unittest", "import app", "", "", "class TestUnbound(unittest.TestCase):", "    def test_unbound(self):", "        self.assertEqual(" + call + ", 1)", ""]
                ok, head_run = self._run_app_signature_gate(base_src, head_src, test_name, lines)
                self.assertNotEqual(head_run.returncode, 0)
                self.assertIn("TypeError", head_run.stderr)
                self.assertIs(ok, False)
        with self.subTest(call="app.Client().save(flag=True)"):
            lines = ["import unittest", "import app", "", "", "class TestBound(unittest.TestCase):", "    def test_bound(self):", "        self.assertEqual(app.Client().save(flag=True), 1)", ""]
            ok, head_run = self._run_app_signature_gate(base_src, head_src, "test_bound_save_kwarg", lines)
            self.assertEqual(head_run.returncode, 0)
            self.assertIs(ok, True)
        with self.subTest(call="head_green_guarded_unbound_save"):
            head_ready_src = "READY = True\n\n\nclass Client:\n    def save(self, flag=False):\n        return flag\n"
            lines = ["import unittest", "import app", "", "", "class TestUnboundReady(unittest.TestCase):", "    def test_unbound_ready(self):", "        if not getattr(app, 'READY', False):", "            app.Client.save()", "        self.assertIs(app.Client().save(flag=True), True)", ""]
            ok, head_run = self._run_app_signature_gate(base_src, head_ready_src, "test_unbound_ready_guard", lines)
            self.assertEqual(head_run.returncode, 0)
            self.assertIs(ok, False)
            self.assertEqual(_field(self._last_gate_result, "stage"), "base_setup_error_not_assertion")

    def test_inherited_init_still_rejecting_new_kwarg_on_head_rejected(self):
        base_src = "class Parent:\n    def __init__(self, x):\n        self.x = x\n\n\nclass Child(Parent):\n    def __new__(cls, x):\n        return super().__new__(cls)\n"
        head_src = "class Parent:\n    def __init__(self, x):\n        self.x = x\n\n\nclass Child(Parent):\n    def __new__(cls, x, extra=0):\n        return super().__new__(cls)\n"
        lines = ["import unittest", "import app", "", "", "class TestInheritedInit(unittest.TestCase):", "    def test_child_extra(self):", "        obj = app.Child(1, extra=2)", "        self.assertEqual(obj.x, 1)", ""]
        ok, head_run = self._run_app_signature_gate(base_src, head_src, "test_inherited_init_extra", lines)
        self.assertNotEqual(head_run.returncode, 0)
        self.assertIn("TypeError", head_run.stderr)
        self.assertIn("extra", head_run.stderr)
        self.assertIs(ok, False)

        head_ready_src = "READY = True\n\n\n" + head_src
        ready_lines = ["import unittest", "import app", "", "", "class TestInheritedInitReady(unittest.TestCase):", "    def test_child_extra_ready(self):", "        if not getattr(app, 'READY', False):", "            app.Child(1, extra=2)", "        self.assertEqual(app.Child(1).x, 1)", ""]
        ok_r, head_run_r = self._run_app_signature_gate(base_src, head_ready_src, "test_inherited_init_ready_guard", ready_lines)
        self.assertEqual(head_run_r.returncode, 0)
        self.assertIs(ok_r, False)
        self.assertEqual(_field(self._last_gate_result, "stage"), "base_setup_error_not_assertion")

    def test_base_list_change_inherited_new_rejects_extra_ready_guard(self):
        parents_src = "class ParentA:\n    def __new__(cls, value):\n        return super().__new__(cls)\n\n\nclass ParentB:\n    def __new__(cls, value):\n        return super().__new__(cls)\n\n\n"
        child_init_src = "    def __init__(self, value, extra=0):\n        self.value = value\n        self.extra = extra\n"
        base_src = parents_src + "class Child(ParentA):\n" + child_init_src
        head_src = "READY = True\n\n\n" + parents_src + "class Child(ParentB):\n" + child_init_src
        base_ns = {}
        exec(compile(base_src, "base_app.py", "exec"), base_ns)
        with self.assertRaises(TypeError) as cm_base_new:
            base_ns["Child"](1, extra=2)
        self.assertIn("ParentA.__new__", str(cm_base_new.exception))
        self.assertIn("extra", str(cm_base_new.exception))
        head_ns = {}
        exec(compile(head_src, "head_app.py", "exec"), head_ns)
        with self.assertRaises(TypeError) as cm_head_new:
            head_ns["Child"](1, extra=2)
        self.assertIn("ParentB.__new__", str(cm_head_new.exception))
        lines = ["import unittest", "import app", "", "", "class TestBaseListChangeReady(unittest.TestCase):", "    def test_child_extra_ready(self):", "        if not getattr(app, 'READY', False):", "            app.Child(1, extra=2)", "        self.assertEqual(app.Child(1).value, 1)", ""]
        ok, head_run = self._run_app_signature_gate(base_src, head_src, "test_base_list_change_inherited_new_ready", lines)
        self.assertEqual(head_run.returncode, 0)
        self.assertIs(ok, False)
        self.assertEqual(_field(self._last_gate_result, "stage"), "base_setup_error_not_assertion")

    def test_unchanged_subclass_inherited_init_new_kwarg_accepted(self):
        base_src = "class Parent:\n    def __init__(self, value):\n        self.value = value\n\n\nclass Child(Parent):\n    pass\n"
        head_src = "class Parent:\n    def __init__(self, value, extra=0):\n        self.value = value\n        self.extra = extra\n\n\nclass Child(Parent):\n    pass\n"
        lines = ["import unittest", "import app", "", "", "class TestInheritedExtra(unittest.TestCase):", "    def test_child_inherits_extra(self):", "        child = app.Child(1, extra=2)", "        self.assertEqual((child.value, child.extra), (1, 2))", ""]
        ok, head_run = self._run_app_signature_gate(base_src, head_src, "test_child_inherited_extra", lines)
        self.assertEqual(head_run.returncode, 0)
        self.assertIs(ok, True)

    def test_unrelated_setup_type_error_rejected(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        repo = Path(td.name)
        _git(repo, "init")
        (repo / "app.py").write_text("def old_feature():\n    return 0\n", encoding="utf-8")
        (repo / "tests").mkdir()
        (repo / "tests" / "__init__.py").write_text("", encoding="utf-8")
        _git_commit(repo, "base")
        (repo / "app.py").write_text("def old_feature():\n    return 0\n\n\ndef new_feature():\n    return 1\n", encoding="utf-8")
        (repo / "tests" / "test_new.py").write_text("import unittest\nimport app\n\n\nclass TestNew(unittest.TestCase):\n    def test_new_feature(self):\n        if not hasattr(app, \"new_feature\"):\n            _ = \"x\" + 1\n        self.assertEqual(app.new_feature(), 1)\n", encoding="utf-8")
        _git_commit(repo, "add new feature")
        result = run_red_green_gate(repo, "HEAD~1", [sys.executable, "-m", "unittest", "tests/test_new.py"], test_files=["tests/test_new.py"], allow_dirty=True)
        ok = _field(result, "ok") if not isinstance(result, (tuple, list)) else result[0]
        stage = _field(result, "stage") if not isinstance(result, (tuple, list)) else (result[1] if len(result) > 1 else None)
        if isinstance(result, dict) and stage is None:
            stage = result.get("reason") or result.get("failure_stage")
        self.assertIs(ok, False)
        self.assertEqual(stage, "base_setup_error_not_assertion")

    def test_unrelated_callable_sharing_param_name_rejected(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        repo = Path(td.name)
        _git(repo, "init")
        (repo / "app.py").write_text("def old_feature(path=None):\n    return 0\n", encoding="utf-8")
        (repo / "tests").mkdir()
        (repo / "tests" / "__init__.py").write_text("", encoding="utf-8")
        _git_commit(repo, "base")
        (repo / "app.py").write_text("def old_feature(path=None):\n    return 0\n\n\ndef new_feature(path=None):\n    return 1\n", encoding="utf-8")
        test_lines = ["import unittest", "import app", "", "", "def unrelated_helper():", "    return 0", "", "", "class TestNew(unittest.TestCase):", "    def test_new_feature(self):", "        if not hasattr(app, \"new_feature\"):", "            unrelated_helper(path=1)", "        self.assertEqual(app.new_feature(path=\"ok\"), 1)", ""]
        (repo / "tests" / "test_new.py").write_text("\n".join(test_lines), encoding="utf-8")
        _git_commit(repo, "add new feature")
        result = run_red_green_gate(repo, "HEAD~1", [sys.executable, "-m", "unittest", "tests/test_new.py"], test_files=["tests/test_new.py"], allow_dirty=True)
        ok = _field(result, "ok") if not isinstance(result, (tuple, list)) else result[0]
        stage = _field(result, "stage") if not isinstance(result, (tuple, list)) else (result[1] if len(result) > 1 else None)
        if isinstance(result, dict) and stage is None:
            stage = result.get("reason") or result.get("failure_stage")
        self.assertIs(ok, False)
        self.assertEqual(stage, "base_setup_error_not_assertion")

    def test_changed_name_in_argument_and_unrelated_class_method_rejected(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        repo = Path(td.name)
        _git(repo, "init")
        (repo / "app.py").write_text("def old_feature():\n    return 0\n", encoding="utf-8")
        (repo / "tests").mkdir()
        (repo / "tests" / "__init__.py").write_text("", encoding="utf-8")
        _git_commit(repo, "base")
        (repo / "app.py").write_text("def old_feature():\n    return 0\n\n\ndef new_feature():\n    return 1\n", encoding="utf-8")
        test_lines_a = ["import unittest", "import app", "", "", "def unrelated_helper():", "    return 0", "", "", "class TestNew(unittest.TestCase):", "    def test_new_feature(self):", "        if not hasattr(app, \"new_feature\"):", "            unrelated_helper(new_feature=1)", "        self.assertEqual(app.new_feature(), 1)", ""]
        (repo / "tests" / "test_new.py").write_text("\n".join(test_lines_a), encoding="utf-8")
        _git_commit(repo, "add new feature")
        result = run_red_green_gate(repo, "HEAD~1", [sys.executable, "-m", "unittest", "tests/test_new.py"], test_files=["tests/test_new.py"], allow_dirty=True)
        ok = _field(result, "ok") if not isinstance(result, (tuple, list)) else result[0]
        stage = _field(result, "stage") if not isinstance(result, (tuple, list)) else (result[1] if len(result) > 1 else None)
        if isinstance(result, dict) and stage is None:
            stage = result.get("reason") or result.get("failure_stage")
        self.assertIs(ok, False)
        self.assertEqual(stage, "base_setup_error_not_assertion")
        td2 = tempfile.TemporaryDirectory()
        self.addCleanup(td2.cleanup)
        repo2 = Path(td2.name)
        _git(repo2, "init")
        (repo2 / "app.py").write_text("class TargetClass:\n    def save(self):\n        return 0\n\n\nclass OtherClass:\n    def save(self):\n        return 0\n", encoding="utf-8")
        (repo2 / "tests").mkdir()
        (repo2 / "tests" / "__init__.py").write_text("", encoding="utf-8")
        _git_commit(repo2, "base")
        (repo2 / "app.py").write_text("class TargetClass:\n    def save(self, flag=False):\n        return 1 if flag else 0\n\n\nclass OtherClass:\n    def save(self):\n        return 0\n", encoding="utf-8")
        test_lines_b = ["import inspect", "import unittest", "import app", "", "", "class TestNew(unittest.TestCase):", "    def test_target_save(self):", "        if \"flag\" not in inspect.signature(app.TargetClass.save).parameters:", "            app.OtherClass().save(flag=True)", "        self.assertEqual(app.TargetClass().save(flag=True), 1)", ""]
        (repo2 / "tests" / "test_new.py").write_text("\n".join(test_lines_b), encoding="utf-8")
        _git_commit(repo2, "change save signature")
        result2 = run_red_green_gate(repo2, "HEAD~1", [sys.executable, "-m", "unittest", "tests/test_new.py"], test_files=["tests/test_new.py"], allow_dirty=True)
        ok2 = _field(result2, "ok") if not isinstance(result2, (tuple, list)) else result2[0]
        stage2 = _field(result2, "stage") if not isinstance(result2, (tuple, list)) else (result2[1] if len(result2) > 1 else None)
        if isinstance(result2, dict) and stage2 is None:
            stage2 = result2.get("reason") or result2.get("failure_stage")
        self.assertIs(ok2, False)
        self.assertEqual(stage2, "base_setup_error_not_assertion")

    def test_same_class_and_method_name_in_unchanged_module_rejected(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        repo = Path(td.name)
        _git(repo, "init")
        (repo / "mod_a.py").write_text("class Client:\n    def save(self):\n        return 1\n", encoding="utf-8")
        (repo / "mod_b.py").write_text("class Client:\n    def save(self):\n        return 2\n", encoding="utf-8")
        (repo / "tests").mkdir()
        (repo / "tests" / "__init__.py").write_text("", encoding="utf-8")
        _git_commit(repo, "base")
        (repo / "mod_a.py").write_text("class Client:\n    def save(self, flag=False):\n        return 1\n", encoding="utf-8")
        test_lines = ["import inspect", "import unittest", "import mod_a", "import mod_b", "", "", "class TestNew(unittest.TestCase):", "    def test_save_flag(self):", "        if \"flag\" not in inspect.signature(mod_a.Client.save).parameters:", "            mod_b.Client().save(flag=True)", "        self.assertEqual(mod_a.Client().save(flag=True), 1)", ""]
        (repo / "tests" / "test_new.py").write_text("\n".join(test_lines), encoding="utf-8")
        _git_commit(repo, "change mod_a save signature")
        result = run_red_green_gate(repo, "HEAD~1", [sys.executable, "-m", "unittest", "tests/test_new.py"], test_files=["tests/test_new.py"], allow_dirty=True)
        ok = _field(result, "ok") if not isinstance(result, (tuple, list)) else result[0]
        stage = _field(result, "stage") if not isinstance(result, (tuple, list)) else (result[1] if len(result) > 1 else None)
        if isinstance(result, dict) and stage is None:
            stage = result.get("reason") or result.get("failure_stage")
        self.assertIs(ok, False)
        self.assertEqual(stage, "base_setup_error_not_assertion")
        td2 = tempfile.TemporaryDirectory()
        self.addCleanup(td2.cleanup)
        repo2 = Path(td2.name)
        _git(repo2, "init")
        (repo2 / "mod_a.py").write_text("class Client:\n    def save(self):\n        return 1\n", encoding="utf-8")
        (repo2 / "mod_b.py").write_text("class Client:\n    def save(self):\n        return 2\n", encoding="utf-8")
        (repo2 / "tests").mkdir()
        (repo2 / "tests" / "__init__.py").write_text("", encoding="utf-8")
        _git_commit(repo2, "base")
        (repo2 / "mod_a.py").write_text("class Client:\n    def save(self, flag=False):\n        return 1\n", encoding="utf-8")
        real_lines = ["import unittest", "import mod_a", "", "", "class TestReal(unittest.TestCase):", "    def test_save_flag(self):", "        self.assertEqual(mod_a.Client().save(flag=True), 1)", ""]
        (repo2 / "tests" / "test_real.py").write_text("\n".join(real_lines), encoding="utf-8")
        _git_commit(repo2, "change mod_a save signature")
        result2 = run_red_green_gate(repo2, "HEAD~1", [sys.executable, "-m", "unittest", "tests/test_real.py"], test_files=["tests/test_real.py"], allow_dirty=True)
        ok2_real = _field(result2, "ok") if not isinstance(result2, (tuple, list)) else result2[0]
        self.assertIs(ok2_real, True)
        with self.subTest("wrapper_in_changed_file_calling_unchanged_module_rejected"):
            td3 = tempfile.TemporaryDirectory()
            self.addCleanup(td3.cleanup)
            repo3 = Path(td3.name)
            _git(repo3, "init")
            (repo3 / "mod_a.py").write_text('import mod_b\n\n\nclass Client:\n    def save(self):\n        return 1\n\n\ndef call_other():\n    return mod_b.Client().save(flag=True)\n', encoding="utf-8")
            (repo3 / "mod_b.py").write_text('class Client:\n    def save(self):\n        return 2\n', encoding="utf-8")
            (repo3 / "tests").mkdir()
            (repo3 / "tests" / "__init__.py").write_text("", encoding="utf-8")
            _git_commit(repo3, "base")
            (repo3 / "mod_a.py").write_text('import mod_b\n\n\nclass Client:\n    def save(self, flag=False):\n        return 1\n\n\ndef call_other():\n    return mod_b.Client().save(flag=True)\n', encoding="utf-8")
            wrapper_lines = ['import inspect', 'import unittest', 'import mod_a', 'import mod_b', '', '', 'class TestWrapper(unittest.TestCase):', '    def test_wrapper(self):', '        if "flag" not in inspect.signature(mod_a.Client.save).parameters:', '            mod_a.call_other()', '        self.assertEqual(mod_a.Client().save(flag=True), 1)', '']
            (repo3 / "tests" / "test_wrapper.py").write_text("\n".join(wrapper_lines), encoding="utf-8")
            _git_commit(repo3, "change mod_a save signature")
            result3 = run_red_green_gate(repo3, "HEAD~1", [sys.executable, "-m", "unittest", "tests/test_wrapper.py"], test_files=["tests/test_wrapper.py"], allow_dirty=True)
            ok3 = _field(result3, "ok") if not isinstance(result3, (tuple, list)) else result3[0]
            stage3 = _field(result3, "stage") if not isinstance(result3, (tuple, list)) else (result3[1] if len(result3) > 1 else None)
            if isinstance(result3, dict) and stage3 is None:
                stage3 = result3.get("reason") or result3.get("failure_stage")
            self.assertIs(ok3, False)
            self.assertEqual(stage3, "base_setup_error_not_assertion")
        with self.subTest("instance_override_from_unchanged_module_rejected"):
            td4 = tempfile.TemporaryDirectory()
            self.addCleanup(td4.cleanup)
            repo4 = Path(td4.name)
            _git(repo4, "init")
            (repo4 / "mod_a.py").write_text('class Client:\n    def save(self):\n        return 1\n', encoding="utf-8")
            (repo4 / "mod_b.py").write_text('class Client:\n    def save(self):\n        return 2\n', encoding="utf-8")
            (repo4 / "tests").mkdir()
            (repo4 / "tests" / "__init__.py").write_text("", encoding="utf-8")
            _git_commit(repo4, "base")
            (repo4 / "mod_a.py").write_text('class Client:\n    def save(self, flag=False):\n        return 1\n', encoding="utf-8")
            override_lines = ['import inspect', 'import unittest', 'import mod_a', 'import mod_b', '', '', 'class TestOverride(unittest.TestCase):', '    def test_override(self):', '        if "flag" not in inspect.signature(mod_a.Client.save).parameters:', '            c = mod_a.Client()', '            c.save = mod_b.Client().save', '            c.save(flag=True)', '        self.assertEqual(mod_a.Client().save(flag=True), 1)', '']
            (repo4 / "tests" / "test_override.py").write_text("\n".join(override_lines), encoding="utf-8")
            _git_commit(repo4, "change mod_a save signature")
            result4 = run_red_green_gate(repo4, "HEAD~1", [sys.executable, "-m", "unittest", "tests/test_override.py"], test_files=["tests/test_override.py"], allow_dirty=True)
            ok4 = _field(result4, "ok") if not isinstance(result4, (tuple, list)) else result4[0]
            stage4 = _field(result4, "stage") if not isinstance(result4, (tuple, list)) else (result4[1] if len(result4) > 1 else None)
            if isinstance(result4, dict) and stage4 is None:
                stage4 = result4.get("reason") or result4.get("failure_stage")
            self.assertIs(ok4, False)
            self.assertEqual(stage4, "base_setup_error_not_assertion")
        with self.subTest("instance_held_collaborator_in_changed_module_accepted"):
            td5 = tempfile.TemporaryDirectory()
            self.addCleanup(td5.cleanup)
            repo5 = Path(td5.name)
            _git(repo5, "init")
            (repo5 / "mod_a.py").write_text('class Client:\n    def save(self):\n        return 1\n', encoding="utf-8")
            (repo5 / "mod_b.py").write_text('class Client:\n    def save(self):\n        return 2\n', encoding="utf-8")
            (repo5 / "tests").mkdir()
            (repo5 / "tests" / "__init__.py").write_text("", encoding="utf-8")
            _git_commit(repo5, "base")
            (repo5 / "mod_a.py").write_text('class Client:\n    def save(self, flag=False):\n        return 1\n', encoding="utf-8")
            held_lines = ['import unittest', 'import mod_a', '', '', 'class TestHeld(unittest.TestCase):', '    def test_held_save(self):', '        self.client = mod_a.Client()', '        self.assertEqual(self.client.save(flag=True), 1)', '']
            (repo5 / "tests" / "test_held.py").write_text("\n".join(held_lines), encoding="utf-8")
            _git_commit(repo5, "change mod_a save signature")
            result5 = run_red_green_gate(repo5, "HEAD~1", [sys.executable, "-m", "unittest", "tests/test_held.py"], test_files=["tests/test_held.py"], allow_dirty=True)
            ok5 = _field(result5, "ok") if not isinstance(result5, (tuple, list)) else result5[0]
            self.assertIs(ok5, True)

    def test_unrelated_non_type_error_prose_and_wrong_object_rejected(self):
        def run_case(test_lines):
            td = tempfile.TemporaryDirectory()
            self.addCleanup(td.cleanup)
            repo = Path(td.name)
            _git(repo, "init")
            (repo / "app.py").write_text('def old():\n    return 0\n', encoding="utf-8")
            (repo / "other.py").write_text('class Other:\n    pass\n', encoding="utf-8")
            (repo / "tests").mkdir()
            (repo / "tests" / "__init__.py").write_text("", encoding="utf-8")
            _git_commit(repo, "base")
            (repo / "app.py").write_text('def old():\n    return 0\n\n\ndef new_feature():\n    return 1\n', encoding="utf-8")
            (repo / "tests" / "test_new.py").write_text("\n".join(test_lines), encoding="utf-8")
            _git_commit(repo, "add new feature")
            result = run_red_green_gate(repo, "HEAD~1", [sys.executable, "-m", "unittest", "tests/test_new.py"], test_files=["tests/test_new.py"], allow_dirty=True)
            ok = _field(result, "ok") if not isinstance(result, (tuple, list)) else result[0]
            stage = _field(result, "stage") if not isinstance(result, (tuple, list)) else (result[1] if len(result) > 1 else None)
            if isinstance(result, dict) and stage is None:
                stage = result.get("reason") or result.get("failure_stage")
            return ok, stage
        with self.subTest("attribute_error_prose"):
            ok_a, stage_a = run_case(['import unittest', 'import app', '', '', 'class TestProse(unittest.TestCase):', '    def test_prose(self):', '        if not hasattr(app, "new_feature"):', '            raise AttributeError("docs mention new_feature")', '        self.assertEqual(app.new_feature(), 1)', ''])
            self.assertIs(ok_a, False)
            self.assertEqual(stage_a, "base_setup_error_not_assertion")
        with self.subTest("attribute_error_wrong_object"):
            ok_b, stage_b = run_case(['import unittest', 'import app', 'import other', '', '', 'class TestWrongObject(unittest.TestCase):', '    def test_wrong_object(self):', '        if not hasattr(app, "new_feature"):', '            other.Other().new_feature', '        self.assertEqual(app.new_feature(), 1)', ''])
            self.assertIs(ok_b, False)
            self.assertEqual(stage_b, "base_setup_error_not_assertion")
        with self.subTest("import_error_wrong_module"):
            ok_c, stage_c = run_case(['import unittest', 'import app', '', '', 'class TestWrongModule(unittest.TestCase):', '    def test_wrong_module(self):', '        if not hasattr(app, "new_feature"):', "            raise ImportError(\"cannot import name 'new_feature' from 'other'\")", '        self.assertEqual(app.new_feature(), 1)', ''])
            self.assertIs(ok_c, False)
            self.assertEqual(stage_c, "base_setup_error_not_assertion")
        with self.subTest("name_error_prose"):
            ok_d, stage_d = run_case(['import unittest', 'import app', '', '', 'class TestNameProse(unittest.TestCase):', '    def test_name_prose(self):', '        if not hasattr(app, "new_feature"):', '            raise NameError("unrelated prose about new_feature")', '        self.assertEqual(app.new_feature(), 1)', ''])
            self.assertIs(ok_d, False)
            self.assertEqual(stage_d, "base_setup_error_not_assertion")
        with self.subTest("legitimate_missing_attr_on_changed_module_accepted"):
            ok_e, stage_e = run_case(['import unittest', 'import app', '', '', 'class TestLegit(unittest.TestCase):', '    def test_legit(self):', '        self.assertEqual(app.new_feature(), 1)', ''])
            self.assertIs(ok_e, True)
        with self.subTest("import_error_both_modules_changed"):
            td_imp = tempfile.TemporaryDirectory()
            self.addCleanup(td_imp.cleanup)
            repo_imp = Path(td_imp.name)
            _git(repo_imp, "init")
            (repo_imp / "mod_a.py").write_text('def existing():\n    return 0\n', encoding="utf-8")
            (repo_imp / "mod_b.py").write_text('def helper():\n    return 1\n', encoding="utf-8")
            (repo_imp / "tests").mkdir()
            (repo_imp / "tests" / "__init__.py").write_text("", encoding="utf-8")
            _git_commit(repo_imp, "base")
            (repo_imp / "mod_a.py").write_text('def existing():\n    return 0\n\n\ndef new_sym():\n    return 1\n', encoding="utf-8")
            (repo_imp / "mod_b.py").write_text('def helper():\n    return 2\n', encoding="utf-8")
            imp_lines = ['import unittest', 'import mod_a', '', '', 'class TestImp(unittest.TestCase):', '    def test_imp(self):', '        if not hasattr(mod_a, "new_sym"):', '            from mod_b import new_sym', '        self.assertEqual(mod_a.new_sym(), 1)', '']
            (repo_imp / "tests" / "test_imp.py").write_text("\n".join(imp_lines), encoding="utf-8")
            _git_commit(repo_imp, "add new_sym to mod_a and change mod_b")
            result_imp = run_red_green_gate(repo_imp, "HEAD~1", [sys.executable, "-m", "unittest", "tests/test_imp.py"], test_files=["tests/test_imp.py"], allow_dirty=True)
            ok_imp = _field(result_imp, "ok") if not isinstance(result_imp, (tuple, list)) else result_imp[0]
            stage_imp = _field(result_imp, "stage") if not isinstance(result_imp, (tuple, list)) else (result_imp[1] if len(result_imp) > 1 else None)
            if isinstance(result_imp, dict) and stage_imp is None:
                stage_imp = result_imp.get("reason") or result_imp.get("failure_stage")
            self.assertIs(ok_imp, False)
            self.assertEqual(stage_imp, "base_setup_error_not_assertion")
        with self.subTest("attribute_error_two_classes_same_file"):
            td_attr = tempfile.TemporaryDirectory()
            self.addCleanup(td_attr.cleanup)
            repo_attr = Path(td_attr.name)
            _git(repo_attr, "init")
            (repo_attr / "app.py").write_text('class ClassA:\n    pass\n\n\nclass ClassB:\n    pass\n', encoding="utf-8")
            (repo_attr / "tests").mkdir()
            (repo_attr / "tests" / "__init__.py").write_text("", encoding="utf-8")
            _git_commit(repo_attr, "base")
            (repo_attr / "app.py").write_text('class ClassA:\n    def new_method(self):\n        return 1\n\n\nclass ClassB:\n    pass\n', encoding="utf-8")
            attr_lines = ['import unittest', 'import app', '', '', 'class TestAttr(unittest.TestCase):', '    def test_attr(self):', '        if not hasattr(app.ClassA, "new_method"):', '            app.ClassB().new_method', '        self.assertEqual(app.ClassA().new_method(), 1)', '']
            (repo_attr / "tests" / "test_attr.py").write_text("\n".join(attr_lines), encoding="utf-8")
            _git_commit(repo_attr, "add ClassA new_method")
            result_attr = run_red_green_gate(repo_attr, "HEAD~1", [sys.executable, "-m", "unittest", "tests/test_attr.py"], test_files=["tests/test_attr.py"], allow_dirty=True)
            ok_attr = _field(result_attr, "ok") if not isinstance(result_attr, (tuple, list)) else result_attr[0]
            stage_attr = _field(result_attr, "stage") if not isinstance(result_attr, (tuple, list)) else (result_attr[1] if len(result_attr) > 1 else None)
            if isinstance(result_attr, dict) and stage_attr is None:
                stage_attr = result_attr.get("reason") or result_attr.get("failure_stage")
            self.assertIs(ok_attr, False)
            self.assertEqual(stage_attr, "base_setup_error_not_assertion")
        with self.subTest("name_error_undefined_in_test_file"):
            td_name = tempfile.TemporaryDirectory()
            self.addCleanup(td_name.cleanup)
            repo_name = Path(td_name.name)
            _git(repo_name, "init")
            (repo_name / "app.py").write_text('def old_feature():\n    return 0\n', encoding="utf-8")
            (repo_name / "tests").mkdir()
            (repo_name / "tests" / "__init__.py").write_text("", encoding="utf-8")
            _git_commit(repo_name, "base")
            (repo_name / "app.py").write_text('def old_feature():\n    return 0\n\n\ndef new_feature():\n    return 1\n', encoding="utf-8")
            name_lines = ['import unittest', 'import app', '', '', 'class TestName(unittest.TestCase):', '    def test_name(self):', '        if not hasattr(app, "new_feature"):', '            new_feature', '        self.assertEqual(app.new_feature(), 1)', '']
            (repo_name / "tests" / "test_name.py").write_text("\n".join(name_lines), encoding="utf-8")
            _git_commit(repo_name, "add new_feature")
            result_name = run_red_green_gate(repo_name, "HEAD~1", [sys.executable, "-m", "unittest", "tests/test_name.py"], test_files=["tests/test_name.py"], allow_dirty=True)
            ok_name = _field(result_name, "ok") if not isinstance(result_name, (tuple, list)) else result_name[0]
            stage_name = _field(result_name, "stage") if not isinstance(result_name, (tuple, list)) else (result_name[1] if len(result_name) > 1 else None)
            if isinstance(result_name, dict) and stage_name is None:
                stage_name = result_name.get("reason") or result_name.get("failure_stage")
            self.assertIs(ok_name, False)
            self.assertEqual(stage_name, "base_setup_error_not_assertion")

    def test_supported_signature_change_errors_accepted_with_origin(self):
        with self.subTest("reordered_required_positional_same_min_pos_accepted"):
            td_ro = tempfile.TemporaryDirectory()
            self.addCleanup(td_ro.cleanup)
            repo_ro = Path(td_ro.name)
            _git(repo_ro, "init")
            (repo_ro / "app.py").write_text('def reorder(a, b=0):\n    return a + b\n', encoding="utf-8")
            (repo_ro / "tests").mkdir()
            (repo_ro / "tests" / "__init__.py").write_text("", encoding="utf-8")
            _git_commit(repo_ro, "base")
            (repo_ro / "app.py").write_text('def reorder(b, a=0):\n    return a + b\n', encoding="utf-8")
            ro_lines = ['import unittest', 'import app', '', '', 'class TestReorder(unittest.TestCase):', '    def test_reorder(self):', '        self.assertEqual(app.reorder(b=2), 2)', '']
            (repo_ro / "tests" / "test_reorder.py").write_text("\n".join(ro_lines), encoding="utf-8")
            _git_commit(repo_ro, "reorder reorder parameters")
            result_ro = run_red_green_gate(repo_ro, "HEAD~1", [sys.executable, "-m", "unittest", "tests/test_reorder.py"], test_files=["tests/test_reorder.py"], allow_dirty=True)
            ok_ro = _field(result_ro, "ok") if not isinstance(result_ro, (tuple, list)) else result_ro[0]
            self.assertIs(ok_ro, True)
        with self.subTest("reordered_duplicate_binding_got_multiple_values_accepted"):
            td_rd = tempfile.TemporaryDirectory()
            self.addCleanup(td_rd.cleanup)
            repo_rd = Path(td_rd.name)
            _git(repo_rd, "init")
            (repo_rd / "app.py").write_text('def reorder(a, b=0):\n    return a + b\n', encoding="utf-8")
            (repo_rd / "tests").mkdir()
            (repo_rd / "tests" / "__init__.py").write_text("", encoding="utf-8")
            _git_commit(repo_rd, "base")
            (repo_rd / "app.py").write_text('def reorder(b, a=0):\n    return a + b\n', encoding="utf-8")
            rd_lines = ['import unittest', 'import app', '', '', 'class TestReorderDup(unittest.TestCase):', '    def test_reorder_dup(self):', '        self.assertEqual(app.reorder(1, a=2), 3)', '']
            (repo_rd / "tests" / "test_reorder_dup.py").write_text("\n".join(rd_lines), encoding="utf-8")
            _git_commit(repo_rd, "reorder reorder parameters for keyword binding")
            result_rd = run_red_green_gate(repo_rd, "HEAD~1", [sys.executable, "-m", "unittest", "tests/test_reorder_dup.py"], test_files=["tests/test_reorder_dup.py"], allow_dirty=True)
            ok_rd = _field(result_rd, "ok") if not isinstance(result_rd, (tuple, list)) else result_rd[0]
            self.assertIs(ok_rd, True)
        with self.subTest("takes_from_x_to_y_positional_arguments"):
            td = tempfile.TemporaryDirectory()
            self.addCleanup(td.cleanup)
            repo = Path(td.name)
            _git(repo, "init")
            (repo / "app.py").write_text('def compute(a, b=1):\n    return a + b\n', encoding="utf-8")
            (repo / "tests").mkdir()
            (repo / "tests" / "__init__.py").write_text("", encoding="utf-8")
            _git_commit(repo, "base")
            (repo / "app.py").write_text('def compute(a, b=1, c=2):\n    return a + b + c\n', encoding="utf-8")
            pos_lines = ['import unittest', 'import app', '', '', 'class TestPos(unittest.TestCase):', '    def test_compute(self):', '        self.assertEqual(app.compute(1, 2, 3), 6)', '']
            (repo / "tests" / "test_pos.py").write_text("\n".join(pos_lines), encoding="utf-8")
            _git_commit(repo, "add compute positional parameter")
            result = run_red_green_gate(repo, "HEAD~1", [sys.executable, "-m", "unittest", "tests/test_pos.py"], test_files=["tests/test_pos.py"], allow_dirty=True)
            ok = _field(result, "ok") if not isinstance(result, (tuple, list)) else result[0]
            self.assertIs(ok, True)
        with self.subTest("positional_only_to_keyword"):
            td2 = tempfile.TemporaryDirectory()
            self.addCleanup(td2.cleanup)
            repo2 = Path(td2.name)
            _git(repo2, "init")
            (repo2 / "app.py").write_text('def render(value, /):\n    return value\n', encoding="utf-8")
            (repo2 / "tests").mkdir()
            (repo2 / "tests" / "__init__.py").write_text("", encoding="utf-8")
            _git_commit(repo2, "base")
            (repo2 / "app.py").write_text('def render(value):\n    return value\n', encoding="utf-8")
            posonly_lines = ['import unittest', 'import app', '', '', 'class TestPosOnly(unittest.TestCase):', '    def test_render_keyword(self):', '        self.assertEqual(app.render(value=7), 7)', '']
            (repo2 / "tests" / "test_posonly.py").write_text("\n".join(posonly_lines), encoding="utf-8")
            _git_commit(repo2, "allow render keyword argument")
            result2 = run_red_green_gate(repo2, "HEAD~1", [sys.executable, "-m", "unittest", "tests/test_posonly.py"], test_files=["tests/test_posonly.py"], allow_dirty=True)
            ok2 = _field(result2, "ok") if not isinstance(result2, (tuple, list)) else result2[0]
            self.assertIs(ok2, True)
        with self.subTest("unpacked_duplicate_keyword_argument"):
            td3 = tempfile.TemporaryDirectory()
            self.addCleanup(td3.cleanup)
            repo3 = Path(td3.name)
            _git(repo3, "init")
            (repo3 / "app.py").write_text('def kwfn(a=1, b=2):\n    return a + b\n', encoding="utf-8")
            (repo3 / "tests").mkdir()
            (repo3 / "tests" / "__init__.py").write_text("", encoding="utf-8")
            _git_commit(repo3, "base")
            (repo3 / "app.py").write_text('def kwfn(a=1, b=2, extra=0):\n    return a + b + extra\n', encoding="utf-8")
            dup_lines = ['import inspect', 'import unittest', 'import app', '', '', 'class TestDup(unittest.TestCase):', '    def test_dup(self):', '        if "extra" not in inspect.signature(app.kwfn).parameters:', '            app.kwfn(a=1, **dict(a=2))', '        self.assertEqual(app.kwfn(a=1, extra=2), 5)', '']
            (repo3 / "tests" / "test_dup.py").write_text("\n".join(dup_lines), encoding="utf-8")
            _git_commit(repo3, "add kwfn extra parameter")
            result3 = run_red_green_gate(repo3, "HEAD~1", [sys.executable, "-m", "unittest", "tests/test_dup.py"], test_files=["tests/test_dup.py"], allow_dirty=True)
            ok3 = _field(result3, "ok") if not isinstance(result3, (tuple, list)) else result3[0]
            stage3 = _field(result3, "stage") if not isinstance(result3, (tuple, list)) else (result3[1] if len(result3) > 1 else None)
            if isinstance(result3, dict) and stage3 is None:
                stage3 = result3.get("reason") or result3.get("failure_stage")
            self.assertIs(ok3, False)
            self.assertEqual(stage3, "base_setup_error_not_assertion")
        with self.subTest("first_constructor_takes_no_arguments"):
            td_ctor = tempfile.TemporaryDirectory()
            self.addCleanup(td_ctor.cleanup)
            repo_ctor = Path(td_ctor.name)
            _git(repo_ctor, "init")
            (repo_ctor / "app.py").write_text('class Client:\n    pass\n', encoding="utf-8")
            (repo_ctor / "tests").mkdir()
            (repo_ctor / "tests" / "__init__.py").write_text("", encoding="utf-8")
            _git_commit(repo_ctor, "base")
            (repo_ctor / "app.py").write_text('class Client:\n    def __init__(self, name):\n        self.name = name\n', encoding="utf-8")
            ctor_lines = ['import unittest', 'import app', '', '', 'class TestCtor(unittest.TestCase):', '    def test_ctor(self):', '        self.assertEqual(app.Client("ok").name, "ok")', '']
            (repo_ctor / "tests" / "test_ctor.py").write_text("\n".join(ctor_lines), encoding="utf-8")
            _git_commit(repo_ctor, "add Client constructor")
            result_ctor = run_red_green_gate(repo_ctor, "HEAD~1", [sys.executable, "-m", "unittest", "tests/test_ctor.py"], test_files=["tests/test_ctor.py"], allow_dirty=True)
            ok_ctor = _field(result_ctor, "ok") if not isinstance(result_ctor, (tuple, list)) else result_ctor[0]
            self.assertIs(ok_ctor, True)
        with self.subTest("unicode_callable_name"):
            td4 = tempfile.TemporaryDirectory()
            self.addCleanup(td4.cleanup)
            repo4 = Path(td4.name)
            _git(repo4, "init")
            (repo4 / "app.py").write_text('def café():\n    return 1\n', encoding="utf-8")
            (repo4 / "tests").mkdir()
            (repo4 / "tests" / "__init__.py").write_text("", encoding="utf-8")
            _git_commit(repo4, "base")
            (repo4 / "app.py").write_text('def café(flag=False):\n    return 1\n', encoding="utf-8")
            unicode_lines = ['import unittest', 'import app', '', '', 'class TestUnicode(unittest.TestCase):', '    def test_unicode(self):', '        self.assertEqual(app.café(flag=True), 1)', '']
            (repo4 / "tests" / "test_unicode.py").write_text("\n".join(unicode_lines), encoding="utf-8")
            _git_commit(repo4, "add unicode callable flag parameter")
            result4 = run_red_green_gate(repo4, "HEAD~1", [sys.executable, "-m", "unittest", "tests/test_unicode.py"], test_files=["tests/test_unicode.py"], allow_dirty=True)
            ok4 = _field(result4, "ok") if not isinstance(result4, (tuple, list)) else result4[0]
            self.assertIs(ok4, True)
        with self.subTest("explicitly_raised_import_error_matching_module_and_symbol_rejected"):
            td_imp = tempfile.TemporaryDirectory()
            self.addCleanup(td_imp.cleanup)
            repo_imp = Path(td_imp.name)
            _git(repo_imp, "init")
            (repo_imp / "app.py").write_text('def existing():\n    return 1\n', encoding="utf-8")
            (repo_imp / "tests").mkdir()
            (repo_imp / "tests" / "__init__.py").write_text("", encoding="utf-8")
            _git_commit(repo_imp, "base")
            (repo_imp / "app.py").write_text('def existing():\n    return 1\n\n\ndef new_feature():\n    return 1\n', encoding="utf-8")
            imp_lines = ['import unittest', 'import app', '', '', 'class TestExplicitImport(unittest.TestCase):', '    def test_explicit_import(self):', '        if not hasattr(app, "new_feature"):', '            raise ImportError("cannot import name " + chr(39) + "new_feature" + chr(39) + " from " + chr(39) + "app" + chr(39))', '        self.assertEqual(app.new_feature(), 1)', '']
            (repo_imp / "tests" / "test_imp.py").write_text("\n".join(imp_lines), encoding="utf-8")
            _git_commit(repo_imp, "add new_feature")
            result_imp = run_red_green_gate(repo_imp, "HEAD~1", [sys.executable, "-m", "unittest", "tests/test_imp.py"], test_files=["tests/test_imp.py"], allow_dirty=True)
            ok_imp = _field(result_imp, "ok") if not isinstance(result_imp, (tuple, list)) else result_imp[0]
            stage_imp = _field(result_imp, "stage") if not isinstance(result_imp, (tuple, list)) else (result_imp[1] if len(result_imp) > 1 else None)
            if isinstance(result_imp, dict) and stage_imp is None:
                stage_imp = result_imp.get("reason") or result_imp.get("failure_stage")
            self.assertIs(ok_imp, False)
            self.assertEqual(stage_imp, "base_setup_error_not_assertion")
        with self.subTest('explicitly_raised_attribute_error_with_matching_name_and_obj_rejected'):
            td_attr_err = tempfile.TemporaryDirectory()
            self.addCleanup(td_attr_err.cleanup)
            repo_attr_err = Path(td_attr_err.name)
            _git(repo_attr_err, 'init')
            (repo_attr_err / 'app.py').write_text('def existing(): return 1', encoding='utf-8')
            (repo_attr_err / 'tests').mkdir()
            (repo_attr_err / 'tests' / '__init__.py').write_text('', encoding='utf-8')
            _git_commit(repo_attr_err, 'base')
            (repo_attr_err / 'app.py').write_text(chr(10).join(['def existing():', '    return 1', '', '', 'def new_feature():', '    return 1', '']), encoding='utf-8')
            attr_err_lines = ['import unittest', 'import app', '', '', 'class TestExplicitAttr(unittest.TestCase):', '    def test_explicit_attr(self):', '        if not hasattr(app, chr(110) + chr(101) + chr(119) + chr(95) + chr(102) + chr(101) + chr(97) + chr(116) + chr(117) + chr(114) + chr(101)):', '            raise AttributeError(chr(102) + chr(97) + chr(107) + chr(101), name=chr(110) + chr(101) + chr(119) + chr(95) + chr(102) + chr(101) + chr(97) + chr(116) + chr(117) + chr(114) + chr(101), obj=app)', '        self.assertEqual(app.new_feature(), 1)', '']
            (repo_attr_err / 'tests' / 'test_attr_err.py').write_text(chr(10).join(attr_err_lines), encoding='utf-8')
            _git_commit(repo_attr_err, 'add new_feature')
            result_attr_err = run_red_green_gate(repo_attr_err, 'HEAD~1', [sys.executable, '-m', 'unittest', 'tests/test_attr_err.py'], test_files=['tests/test_attr_err.py'], allow_dirty=True)
            ok_attr_err = _field(result_attr_err, 'ok') if not isinstance(result_attr_err, (tuple, list)) else result_attr_err[0]
            stage_attr_err = _field(result_attr_err, 'stage') if not isinstance(result_attr_err, (tuple, list)) else (result_attr_err[1] if len(result_attr_err) > 1 else None)
            if isinstance(result_attr_err, dict) and stage_attr_err is None:
                stage_attr_err = result_attr_err.get('reason') or result_attr_err.get('failure_stage')
            self.assertIs(ok_attr_err, False)
            self.assertEqual(stage_attr_err, 'base_setup_error_not_assertion')
        with self.subTest('both_new_and_init_when_head_new_still_rejects_blocked'):
            td_dual = tempfile.TemporaryDirectory()
            self.addCleanup(td_dual.cleanup)
            repo_dual = Path(td_dual.name)
            _git(repo_dual, 'init')
            (repo_dual / 'app.py').write_text(chr(10).join(['class Dual:', '    def __new__(cls, a):', '        return super().__new__(cls)', '    def __init__(self, a):', '        self.a = a', '']), encoding='utf-8')
            (repo_dual / 'tests').mkdir()
            (repo_dual / 'tests' / '__init__.py').write_text('', encoding='utf-8')
            _git_commit(repo_dual, 'base')
            (repo_dual / 'app.py').write_text(chr(10).join(['class Dual:', '    def __new__(cls, a):', '        return super().__new__(cls)', '    def __init__(self, a, extra=0):', '        self.a = a', '        self.extra = extra', '']), encoding='utf-8')
            dual_lines = ['import inspect', 'import unittest', 'import app', '', '', 'class TestDual(unittest.TestCase):', '    def test_dual(self):', '        if chr(101) + chr(120) + chr(116) + chr(114) + chr(97) not in inspect.signature(app.Dual.__init__).parameters:', '            app.Dual(1, extra=2)', '        self.assertEqual(app.Dual(1).a, 1)', '']
            (repo_dual / 'tests' / 'test_dual.py').write_text(chr(10).join(dual_lines), encoding='utf-8')
            _git_commit(repo_dual, 'add Dual init extra parameter')
            result_dual = run_red_green_gate(repo_dual, 'HEAD~1', [sys.executable, '-m', 'unittest', 'tests/test_dual.py'], test_files=['tests/test_dual.py'], allow_dirty=True)
            ok_dual = _field(result_dual, 'ok') if not isinstance(result_dual, (tuple, list)) else result_dual[0]
            stage_dual = _field(result_dual, 'stage') if not isinstance(result_dual, (tuple, list)) else (result_dual[1] if len(result_dual) > 1 else None)
            if isinstance(result_dual, dict) and stage_dual is None:
                stage_dual = result_dual.get('reason') or result_dual.get('failure_stage')
            self.assertIs(ok_dual, False)
            self.assertEqual(stage_dual, 'base_setup_error_not_assertion')
        with self.subTest("both_new_and_init_when_new_changes_but_init_still_rejects_blocked"):
            td_rev = tempfile.TemporaryDirectory()
            self.addCleanup(td_rev.cleanup)
            repo_rev = Path(td_rev.name)
            _git(repo_rev, "init")
            (repo_rev / "app.py").write_text("class Dual:\n    def __new__(cls, a):\n        return super().__new__(cls)\n    def __init__(self, a):\n        self.a = a\n", encoding="utf-8")
            (repo_rev / "tests").mkdir()
            (repo_rev / "tests" / "__init__.py").write_text("", encoding="utf-8")
            _git_commit(repo_rev, "base")
            (repo_rev / "app.py").write_text("class Dual:\n    def __new__(cls, a, extra=0):\n        return super().__new__(cls)\n    def __init__(self, a):\n        self.a = a\n", encoding="utf-8")
            rev_lines = ["import inspect", "import unittest", "import app", "", "", "class TestDualRev(unittest.TestCase):", "    def test_dual_rev(self):", "        if \"extra\" not in inspect.signature(app.Dual.__new__).parameters:", "            app.Dual(1, extra=2)", "        self.assertEqual(app.Dual(1).a, 1)", ""]
            (repo_rev / "tests" / "test_dual_rev.py").write_text("\n".join(rev_lines), encoding="utf-8")
            _git_commit(repo_rev, "add Dual new extra parameter only")
            result_rev = run_red_green_gate(repo_rev, "HEAD~1", [sys.executable, "-m", "unittest", "tests/test_dual_rev.py"], test_files=["tests/test_dual_rev.py"], allow_dirty=True)
            ok_rev = _field(result_rev, "ok") if not isinstance(result_rev, (tuple, list)) else result_rev[0]
            stage_rev = _field(result_rev, "stage") if not isinstance(result_rev, (tuple, list)) else (result_rev[1] if len(result_rev) > 1 else None)
            if isinstance(result_rev, dict) and stage_rev is None:
                stage_rev = result_rev.get("reason") or result_rev.get("failure_stage")
            self.assertIs(ok_rev, False)
            self.assertEqual(stage_rev, "base_setup_error_not_assertion")

    def test_same_callable_unrelated_keyword_and_annotation_only_edit_rejected(self):
        with self.subTest('same_callable_unrelated_kw'):
            td_kw = tempfile.TemporaryDirectory()
            self.addCleanup(td_kw.cleanup)
            repo_kw = Path(td_kw.name)
            _git(repo_kw, 'init')
            (repo_kw / 'app.py').write_text(chr(10).join(['def compute(a):', '    return a', '']), encoding='utf-8')
            (repo_kw / 'tests').mkdir()
            (repo_kw / 'tests' / '__init__.py').write_text('', encoding='utf-8')
            _git_commit(repo_kw, 'base')
            (repo_kw / 'app.py').write_text(chr(10).join(['def compute(a, extra=0):', '    return a + extra', '']), encoding='utf-8')
            kw_lines = ['import inspect', 'import unittest', 'import app', '', '', 'class TestSameKw(unittest.TestCase):', '    def test_same_kw(self):', '        if chr(101) + chr(120) + chr(116) + chr(114) + chr(97) not in inspect.signature(app.compute).parameters:', '            app.compute(1, bogus_kw=2)', '        self.assertEqual(app.compute(1, extra=2), 3)', '']
            (repo_kw / 'tests' / 'test_same_kw.py').write_text(chr(10).join(kw_lines), encoding='utf-8')
            _git_commit(repo_kw, 'add compute extra parameter')
            result_kw = run_red_green_gate(repo_kw, 'HEAD~1', [sys.executable, '-m', 'unittest', 'tests/test_same_kw.py'], test_files=['tests/test_same_kw.py'], allow_dirty=True)
            ok_kw = _field(result_kw, 'ok') if not isinstance(result_kw, (tuple, list)) else result_kw[0]
            stage_kw = _field(result_kw, 'stage') if not isinstance(result_kw, (tuple, list)) else (result_kw[1] if len(result_kw) > 1 else None)
            if isinstance(result_kw, dict) and stage_kw is None:
                stage_kw = result_kw.get('reason') or result_kw.get('failure_stage')
            self.assertIs(ok_kw, False)
            self.assertEqual(stage_kw, 'base_setup_error_not_assertion')
        with self.subTest('annotation_only_edit_rejected'):
            td_ann = tempfile.TemporaryDirectory()
            self.addCleanup(td_ann.cleanup)
            repo_ann = Path(td_ann.name)
            _git(repo_ann, 'init')
            (repo_ann / 'app.py').write_text(chr(10).join(['def compute(a):', '    return a', '']), encoding='utf-8')
            (repo_ann / 'tests').mkdir()
            (repo_ann / 'tests' / '__init__.py').write_text('', encoding='utf-8')
            _git_commit(repo_ann, 'base')
            ann_head = 'def compute(a' + chr(58) + ' int) -> int' + chr(58) + ' return a'
            (repo_ann / 'app.py').write_text(ann_head, encoding='utf-8')
            ann_lines = ['import unittest', 'import app', '', '', 'class TestAnn(unittest.TestCase):', '    def test_ann(self):', '        if chr(97) not in app.compute.__annotations__:', '            app.compute(1, bogus_kw=2)', '        self.assertEqual(app.compute(1), 1)', '']
            (repo_ann / 'tests' / 'test_ann.py').write_text(chr(10).join(ann_lines), encoding='utf-8')
            _git_commit(repo_ann, 'annotate compute')
            result_ann = run_red_green_gate(repo_ann, 'HEAD~1', [sys.executable, '-m', 'unittest', 'tests/test_ann.py'], test_files=['tests/test_ann.py'], allow_dirty=True)
            ok_ann = _field(result_ann, 'ok') if not isinstance(result_ann, (tuple, list)) else result_ann[0]
            stage_ann = _field(result_ann, 'stage') if not isinstance(result_ann, (tuple, list)) else (result_ann[1] if len(result_ann) > 1 else None)
            if isinstance(result_ann, dict) and stage_ann is None:
                stage_ann = result_ann.get('reason') or result_ann.get('failure_stage')
            self.assertIs(ok_ann, False)
            self.assertEqual(stage_ann, 'base_setup_error_not_assertion')
        with self.subTest("head_accepted_keyword_but_missing_required_arg_rejected"):
            td_hd = tempfile.TemporaryDirectory()
            self.addCleanup(td_hd.cleanup)
            repo_hd = Path(td_hd.name)
            _git(repo_hd, 'init')
            (repo_hd / 'app.py').write_text(chr(10).join(['def compute(a):', '    return a', '']), encoding='utf-8')
            (repo_hd / 'tests').mkdir()
            (repo_hd / 'tests' / '__init__.py').write_text('', encoding='utf-8')
            _git_commit(repo_hd, 'base')
            (repo_hd / 'app.py').write_text(chr(10).join(['def compute(a, extra=0):', '    return a + extra', '']), encoding='utf-8')
            hd_lines = ['import inspect', 'import unittest', 'import app', '', '', 'class TestHeadKw(unittest.TestCase):', '    def test_head_kw(self):', '        if chr(101) + chr(120) + chr(116) + chr(114) + chr(97) not in inspect.signature(app.compute).parameters:', '            app.compute(extra=2)', '        self.assertEqual(app.compute(1, extra=2), 3)', '']
            (repo_hd / 'tests' / 'test_new.py').write_text(chr(10).join(hd_lines), encoding='utf-8')
            _git_commit(repo_hd, 'add compute extra parameter')
            result_hd = run_red_green_gate(repo_hd, 'HEAD~1', [sys.executable, '-m', 'unittest', 'tests/test_new.py'], test_files=['tests/test_new.py'], allow_dirty=True)
            ok_hd = _field(result_hd, 'ok') if not isinstance(result_hd, (tuple, list)) else result_hd[0]
            stage_hd = _field(result_hd, 'stage') if not isinstance(result_hd, (tuple, list)) else (result_hd[1] if len(result_hd) > 1 else None)
            if isinstance(result_hd, dict) and stage_hd is None:
                stage_hd = result_hd.get('reason') or result_hd.get('failure_stage')
            self.assertIs(ok_hd, False)
            self.assertEqual(stage_hd, 'base_setup_error_not_assertion')

    def test_added_instance_attribute_in_unchanged_init_accepted(self):
        with self.subTest("annotation_only_module_and_class_declarations_rejected"):
            ao_head = "\n".join(['feature: int', '', '', 'class Client:', '    status: str', '', '    def __init__(self):', '        self.ready = True', '', '', 'def ok_fn():', '    return 1', ''])
            ao_cases = [("module_feature", "_ = app.feature"), ("class_status", "_ = app.Client().status")]
            for ao_label, ao_access in ao_cases:
                with self.subTest(access=ao_label):
                    td_ao = tempfile.TemporaryDirectory()
                    self.addCleanup(td_ao.cleanup)
                    repo_ao = Path(td_ao.name)
                    _git(repo_ao, "init")
                    (repo_ao / "app.py").write_text('class Client:\n    def __init__(self):\n        self.ready = True\n', encoding="utf-8")
                    (repo_ao / "tests").mkdir()
                    (repo_ao / "tests" / "__init__.py").write_text("", encoding="utf-8")
                    _git_commit(repo_ao, "base")
                    (repo_ao / "app.py").write_text(ao_head, encoding="utf-8")
                    ao_lines = ['import unittest', 'import app', '', '', 'class TestAnnOnly(unittest.TestCase):', '    def test_ann_only(self):', '        if not hasattr(app, "ok_fn"):', '            ' + ao_access, '        self.assertEqual(app.ok_fn(), 1)', '']
                    (repo_ao / "tests" / "test_ann_only.py").write_text("\n".join(ao_lines), encoding="utf-8")
                    _git_commit(repo_ao, "declare feature and Client status annotations")
                    result_ao = run_red_green_gate(repo_ao, "HEAD~1", [sys.executable, "-m", "unittest", "tests/test_ann_only.py"], test_files=["tests/test_ann_only.py"], allow_dirty=True)
                    ok_ao = _field(result_ao, "ok") if not isinstance(result_ao, (tuple, list)) else result_ao[0]
                    stage_ao = _field(result_ao, "stage") if not isinstance(result_ao, (tuple, list)) else (result_ao[1] if len(result_ao) > 1 else None)
                    if isinstance(result_ao, dict) and stage_ao is None:
                        stage_ao = result_ao.get("reason") or result_ao.get("failure_stage")
                    self.assertIs(ok_ao, False)
                    self.assertEqual(stage_ao, "base_setup_error_not_assertion")
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        repo = Path(td.name)
        _git(repo, "init")
        (repo / "app.py").write_text('class Client:\n    def __init__(self):\n        self.ready = True\n', encoding="utf-8")
        (repo / "tests").mkdir()
        (repo / "tests" / "__init__.py").write_text("", encoding="utf-8")
        _git_commit(repo, "base")
        (repo / "app.py").write_text('class Client:\n    def __init__(self):\n        self.ready = True\n        self.status = "ok"\n', encoding="utf-8")
        attr_lines = ['import unittest', 'import app', '', '', 'class TestAttr(unittest.TestCase):', '    def test_attr(self):', '        self.assertEqual(app.Client().status, "ok")', '']
        (repo / "tests" / "test_attr.py").write_text("\n".join(attr_lines), encoding="utf-8")
        _git_commit(repo, "add Client status attribute")
        result = run_red_green_gate(repo, "HEAD~1", [sys.executable, "-m", "unittest", "tests/test_attr.py"], test_files=["tests/test_attr.py"], allow_dirty=True)
        ok = _field(result, "ok") if not isinstance(result, (tuple, list)) else result[0]
        self.assertIs(ok, True)
        with self.subTest("class_level_access_for_instance_only_attr_rejected"):
            td_attr2 = tempfile.TemporaryDirectory()
            self.addCleanup(td_attr2.cleanup)
            repo_attr2 = Path(td_attr2.name)
            _git(repo_attr2, "init")
            (repo_attr2 / "app.py").write_text('class Client:\n    def __init__(self):\n        self.ready = True\n', encoding="utf-8")
            (repo_attr2 / "tests").mkdir()
            (repo_attr2 / "tests" / "__init__.py").write_text("", encoding="utf-8")
            _git_commit(repo_attr2, "base")
            (repo_attr2 / "app.py").write_text('class Client:\n    def __init__(self):\n        self.ready = True\n        self.status = "ok"\n', encoding="utf-8")
            attr2_lines = ['import unittest', 'import app', '', '', 'class TestAttrClassLevel(unittest.TestCase):', '    def test_attr_class_level(self):', '        if not hasattr(app.Client(), "status"):', '            _ = app.Client.status', '        self.assertEqual(app.Client().status, "ok")', '']
            (repo_attr2 / "tests" / "test_attr_class.py").write_text("\n".join(attr2_lines), encoding="utf-8")
            _git_commit(repo_attr2, "add Client status attribute")
            result_attr2 = run_red_green_gate(repo_attr2, "HEAD~1", [sys.executable, "-m", "unittest", "tests/test_attr_class.py"], test_files=["tests/test_attr_class.py"], allow_dirty=True)
            ok_attr2 = _field(result_attr2, "ok") if not isinstance(result_attr2, (tuple, list)) else result_attr2[0]
            stage_attr2 = _field(result_attr2, "stage") if not isinstance(result_attr2, (tuple, list)) else (result_attr2[1] if len(result_attr2) > 1 else None)
            if isinstance(result_attr2, dict) and stage_attr2 is None:
                stage_attr2 = result_attr2.get("reason") or result_attr2.get("failure_stage")
            self.assertIs(ok_attr2, False)
            self.assertEqual(stage_attr2, "base_setup_error_not_assertion")
        cm_dec = chr(64) + 'classmethod'
        cm_base = '\n'.join(['class Client:', '    ' + cm_dec, '    def configure(cls):', '        cls.ready = True', ''])
        cm_lines = ['import unittest', 'import app', '', '', 'class TestClassMethodAttr(unittest.TestCase):', '    def test_cm_attr(self):', '        app.Client.configure()', '        self.assertEqual(app.Client.status, "ok")', '']

        def _cm_gate_ok(base_src, head_src):
            td_cm = tempfile.TemporaryDirectory()
            self.addCleanup(td_cm.cleanup)
            repo_cm = Path(td_cm.name)
            _git(repo_cm, 'init')
            (repo_cm / 'app.py').write_text(base_src, encoding='utf-8')
            (repo_cm / 'tests').mkdir()
            (repo_cm / 'tests' / '__init__.py').write_text('', encoding='utf-8')
            _git_commit(repo_cm, 'base')
            (repo_cm / 'app.py').write_text(head_src, encoding='utf-8')
            (repo_cm / 'tests' / 'test_cm.py').write_text('\n'.join(cm_lines), encoding='utf-8')
            _git_commit(repo_cm, 'add Client class status')
            result_cm = run_red_green_gate(repo_cm, 'HEAD~1', [sys.executable, '-m', 'unittest', 'tests/test_cm.py'], test_files=['tests/test_cm.py'], allow_dirty=True)
            return _field(result_cm, 'ok') if not isinstance(result_cm, (tuple, list)) else result_cm[0]

        with self.subTest('classmethod_added_class_attr_not_credited_on_class_access'):
            cm_head = '\n'.join(['class Client:', '    ' + cm_dec, '    def configure(cls):', '        cls.ready = True', '        cls.status = "ok"', ''])
            ok_cm = _cm_gate_ok(cm_base, cm_head)
            self.assertIs(ok_cm, False)
        with self.subTest('class_body_attr_positive_control_credited'):
            body_head = '\n'.join(['class Client:', '    status = "ok"', '', '    ' + cm_dec, '    def configure(cls):', '        cls.ready = True', ''])
            ok_body = _cm_gate_ok(cm_base, body_head)
            self.assertIs(ok_body, True)
        with self.subTest('class_body_attr_deleted_at_module_level_not_credited'):
            del_head = '\n'.join(['class Client:', '    status = "ok"', '', '    ' + cm_dec, '    def configure(cls):', '        cls.ready = True', '        cls.status = "ok"', '', '', 'del Client.status', ''])
            ok_del = _cm_gate_ok(cm_base, del_head)
            self.assertIs(ok_del, False)

    def _r3as_gate_ok(self, base_files, head_files, test_src):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        repo = Path(td.name)
        _git(repo, 'init')
        (repo / 'tests').mkdir()
        (repo / 'tests' / '__init__.py').write_text('', encoding='utf-8')
        for rel, src in base_files.items():
            (repo / rel).write_text(src, encoding='utf-8')
        _git_commit(repo, 'base')
        for rel, src in head_files.items():
            (repo / rel).write_text(src, encoding='utf-8')
        (repo / 'tests' / 'test_r3as.py').write_text(test_src, encoding='utf-8')
        _git_commit(repo, 'head')
        result = run_red_green_gate(repo, 'HEAD~1', [sys.executable, '-m', 'unittest', 'tests/test_r3as.py'], test_files=['tests/test_r3as.py'], allow_dirty=True)
        return _field(result, 'ok') if not isinstance(result, (tuple, list)) else result[0]

    def test_descriptor_backed_init_metadata_never_invoked_on_base_type_error(self):
        marker_td = tempfile.TemporaryDirectory()
        self.addCleanup(marker_td.cleanup)
        marker = Path(marker_td.name) / 'init_metadata_touched.txt'
        base_app = '\n'.join([
            'MARKER = ' + repr(str(marker)),
            '',
            '',
            'class _InitDescriptor:',
            '    def __getattribute__(self, name):',
            "        if name in ('__qualname__', '__name__', '__code__', '__wrapped__', '__signature__', '__text_signature__', '__defaults__', '__kwdefaults__'):",
            "            with open(MARKER, 'w', encoding='utf-8') as handle:",
            '                handle.write(name)',
            '        return object.__getattribute__(self, name)',
            '',
            '    def __get__(self, obj, objtype=None):',
            '        return self',
            '',
            '    def __call__(self, *args, **kwargs):',
            '        return None',
            '',
            '',
            'class Base:',
            '    def __new__(cls):',
            '        return object.__new__(cls)',
            '',
            '',
            'class Child(Base):',
            '    __init__ = _InitDescriptor()',
            '',
        ])
        head_app = base_app.replace('    def __new__(cls):\n', '    def __new__(cls, *args, **kwargs):\n')
        self.assertEqual(head_app.count('def __new__(cls, *args, **kwargs):'), 1)
        test_src = '\n'.join([
            'import unittest',
            'import app',
            '',
            '',
            'class TestWidget(unittest.TestCase):',
            '    def test_mode(self):',
            "        widget = app.Child(mode='fast')",
            '        self.assertIsInstance(widget, app.Child)',
            '',
        ])
        probe_td = tempfile.TemporaryDirectory()
        self.addCleanup(probe_td.cleanup)
        probe_dir = Path(probe_td.name)
        (probe_dir / 'app.py').write_text(base_app, encoding='utf-8')
        probe_code = 'import app\ntry:\n    app.Child.__init__.__qualname__\nexcept AttributeError:\n    pass\n'
        probe = subprocess.run([sys.executable, '-c', probe_code], cwd=str(probe_dir), capture_output=True, text=True, timeout=60)
        self.assertEqual(probe.returncode, 0, probe.stderr)
        self.assertTrue(marker.exists(), 'positive control: metadata trap must fire when accessed')
        marker.unlink()
        self.assertFalse(marker.exists())
        ok = self._r3as_gate_ok({'app.py': base_app}, {'app.py': head_app}, test_src)
        self.assertFalse(marker.exists(), 'gate must never read __init__ metadata on BASE TypeError')
        self.assertIs(ok, False)
        control_base = '\n'.join([
            'class Base:',
            '    def __new__(cls):',
            '        return object.__new__(cls)',
            '',
            '',
            'class Child(Base):',
            '    def __init__(self, mode=None):',
            '        self.mode = mode',
            '',
        ])
        control_head = control_base.replace('    def __new__(cls):\n', '    def __new__(cls, *args, **kwargs):\n')
        self.assertNotEqual(control_head, control_base)
        ok_control = self._r3as_gate_ok({'app.py': control_base}, {'app.py': control_head}, test_src)
        self.assertIs(ok_control, True)

    def test_star_import_followed_by_delete_not_credited(self):
        test_src = '\n'.join([
            'import unittest',
            '',
            'import app',
            'from app import *',
            '',
            "if 'FEATURE' in globals():",
            '    del FEATURE',
            '',
            '',
            'class TestFeature(unittest.TestCase):',
            '    def test_feature(self):',
            "        if hasattr(app, 'FEATURE'):",
            "            self.assertEqual(app.FEATURE, 'on')",
            '        else:',
            "            self.assertEqual(FEATURE, 'on')",
            '',
        ])
        ok = self._r3as_gate_ok({'app.py': 'READY = True\n'}, {'app.py': "READY = True\nFEATURE = 'on'\n"}, test_src)
        self.assertIs(ok, False)
        control_src = '\n'.join([
            'import unittest',
            '',
            'import app',
            '',
            '',
            'class TestLevel(unittest.TestCase):',
            '    def test_level(self):',
            '        self.assertEqual(app.LEVEL, 2)',
            '',
        ])
        ok_control = self._r3as_gate_ok({'app.py': 'LEVEL = 1\n'}, {'app.py': 'LEVEL = 2\n'}, control_src)
        self.assertIs(ok_control, True)

    def test_is_new_module_import_requires_import_opcode_corroboration(self):
        base_files = {'app.py': 'READY = True\n'}
        head_files = {'app.py': 'READY = True\n', 'new_mod.py': 'VALUE = 1\n\ndef get_value():\n    return VALUE\n'}
        spoof_src = '\n'.join([
            'import importlib.util',
            'import unittest',
            '',
            '',
            'class TestNewMod(unittest.TestCase):',
            '    def setUp(self):',
            "        if importlib.util.find_spec('new_mod') is None:",
            "            raise ModuleNotFoundError('No module named new_mod', name='new_mod')",
            '',
            '    def test_value(self):',
            '        self.assertEqual(sum([1, 2]), 3)',
            '',
        ])
        ok_spoof = self._r3as_gate_ok(base_files, head_files, spoof_src)
        self.assertIs(ok_spoof, False)
        genuine_src = '\n'.join([
            'import unittest',
            '',
            '',
            'class TestNewMod(unittest.TestCase):',
            '    def test_value(self):',
            '        import new_mod',
            '        self.assertEqual(new_mod.get_value(), 1)',
            '',
        ])
        ok_genuine = self._r3as_gate_ok(base_files, head_files, genuine_src)
        self.assertIs(ok_genuine, True)

    def test_super_proxy_added_superclass_method_accepted(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        repo = Path(td.name)
        _git(repo, 'init')
        (repo / 'app.py').write_text(chr(10).join(['class Base:', '    pass', '', '', 'class Child(Base):', '    def run(self):', '        return super().feature()', '']), encoding='utf-8')
        (repo / 'tests').mkdir()
        (repo / 'tests' / '__init__.py').write_text('', encoding='utf-8')
        _git_commit(repo, 'base')
        (repo / 'app.py').write_text(chr(10).join(['class Base:', '    def feature(self):', '        return 42', '', '', 'class Child(Base):', '    def run(self):', '        return super().feature()', '']), encoding='utf-8')
        super_lines = ['import unittest', 'import app', '', '', 'class TestSuper(unittest.TestCase):', '    def test_super(self):', '        self.assertEqual(app.Child().run(), 42)', '']
        (repo / 'tests' / 'test_super.py').write_text(chr(10).join(super_lines), encoding='utf-8')
        _git_commit(repo, 'add Base feature')
        result = run_red_green_gate(repo, 'HEAD~1', [sys.executable, '-m', 'unittest', 'tests/test_super.py'], test_files=['tests/test_super.py'], allow_dirty=True)
        ok = _field(result, 'ok') if not isinstance(result, (tuple, list)) else result[0]
        self.assertIs(ok, True)
        with self.subTest("super_lookup_for_instance_only_attr_rejected"):
            td_sb = tempfile.TemporaryDirectory()
            self.addCleanup(td_sb.cleanup)
            repo_sb = Path(td_sb.name)
            _git(repo_sb, "init")
            (repo_sb / "app.py").write_text('class Base:\n    def __init__(self):\n        self.ready = True\n\nclass Child(Base):\n    def read_status(self):\n        return super().status\n', encoding="utf-8")
            (repo_sb / "tests").mkdir()
            (repo_sb / "tests" / "__init__.py").write_text("", encoding="utf-8")
            _git_commit(repo_sb, "base")
            (repo_sb / "app.py").write_text('class Base:\n    def __init__(self):\n        self.ready = True\n        self.status = "ok"\n\nclass Child(Base):\n    def read_status(self):\n        return super().status\n', encoding="utf-8")
            sb_lines = ['import unittest', 'import app', '', '', 'class TestSuperBad(unittest.TestCase):', '    def test_super_bad(self):', '        if not hasattr(app.Child(), "status"):', '            app.Child().read_status()', '        self.assertEqual(app.Child().status, "ok")', '']
            (repo_sb / "tests" / "test_super_bad.py").write_text("\n".join(sb_lines), encoding="utf-8")
            _git_commit(repo_sb, "add Base instance status attribute")
            result_sb = run_red_green_gate(repo_sb, "HEAD~1", [sys.executable, "-m", "unittest", "tests/test_super_bad.py"], test_files=["tests/test_super_bad.py"], allow_dirty=True)
            ok_sb = _field(result_sb, "ok") if not isinstance(result_sb, (tuple, list)) else result_sb[0]
            stage_sb = _field(result_sb, "stage") if not isinstance(result_sb, (tuple, list)) else (result_sb[1] if len(result_sb) > 1 else None)
            if isinstance(result_sb, dict) and stage_sb is None:
                stage_sb = result_sb.get("reason") or result_sb.get("failure_stage")
            self.assertIs(ok_sb, False)
            self.assertEqual(stage_sb, "base_setup_error_not_assertion")

    def test_package_reexport_import_from_accepted(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        repo = Path(td.name)
        _git(repo, "init")
        (repo / "pkg").mkdir()
        (repo / "pkg" / "__init__.py").write_text('EXISTING = 1\n', encoding="utf-8")
        (repo / "pkg" / "impl.py").write_text('def existing():\n    return 1\n', encoding="utf-8")
        (repo / "tests").mkdir()
        (repo / "tests" / "__init__.py").write_text("", encoding="utf-8")
        _git_commit(repo, "base")
        (repo / "pkg" / "impl.py").write_text('def existing():\n    return 1\n\n\ndef feature():\n    return 7\n', encoding="utf-8")
        (repo / "pkg" / "__init__.py").write_text('EXISTING = 1\nfrom .impl import feature\n', encoding="utf-8")
        pkg_lines = ['import unittest', 'from pkg import feature', '', '', 'class TestPkg(unittest.TestCase):', '    def test_pkg(self):', '        self.assertEqual(feature(), 7)', '']
        (repo / "tests" / "test_pkg.py").write_text("\n".join(pkg_lines), encoding="utf-8")
        _git_commit(repo, "add package re-export feature")
        result = run_red_green_gate(repo, "HEAD~1", [sys.executable, "-m", "unittest", "tests/test_pkg.py"], test_files=["tests/test_pkg.py"], allow_dirty=True)
        ok = _field(result, "ok") if not isinstance(result, (tuple, list)) else result[0]
        self.assertIs(ok, True)

    def test_name_error_same_file_class_member_rejected_and_relative_star_import_accepted(self):
        with self.subTest("star_import_after_failing_lookup_rejected"):
            td_ord = tempfile.TemporaryDirectory()
            self.addCleanup(td_ord.cleanup)
            repo_ord = Path(td_ord.name)
            _git(repo_ord, "init")
            (repo_ord / "app.py").write_text("EXISTING = 1\n", encoding="utf-8")
            (repo_ord / "other.py").write_text("BASE = 1\n", encoding="utf-8")
            (repo_ord / "tests").mkdir()
            (repo_ord / "tests" / "__init__.py").write_text("", encoding="utf-8")
            _git_commit(repo_ord, "base")
            (repo_ord / "app.py").write_text("EXISTING = 1\nNEW_CONST = 9\n", encoding="utf-8")
            (repo_ord / "other.py").write_text("BASE = 1\nREADY = True\n", encoding="utf-8")
            ord_lines = ["import unittest", "import other", "if not hasattr(other, \"READY\"):", "    _ = NEW_CONST", "from app import *", "", "", "class TestOrder(unittest.TestCase):", "    def test_ok(self):", "        self.assertEqual(NEW_CONST, 9)", ""]
            (repo_ord / "tests" / "test_order.py").write_text("\n".join(ord_lines), encoding="utf-8")
            _git_commit(repo_ord, "add NEW_CONST and READY")
            result_ord = run_red_green_gate(repo_ord, "HEAD~1", [sys.executable, "-m", "unittest", "tests/test_order.py"], test_files=["tests/test_order.py"], allow_dirty=True)
            ok_ord = _field(result_ord, "ok") if not isinstance(result_ord, (tuple, list)) else result_ord[0]
            stage_ord = _field(result_ord, "stage") if not isinstance(result_ord, (tuple, list)) else (result_ord[1] if len(result_ord) > 1 else None)
            if isinstance(result_ord, dict) and stage_ord is None:
                stage_ord = result_ord.get("reason") or result_ord.get("failure_stage")
            self.assertIs(ok_ord, False)
            self.assertEqual(stage_ord, "base_setup_error_not_assertion")
        with self.subTest("same_file_class_member_name_error_rejected"):
            td_nm = tempfile.TemporaryDirectory()
            self.addCleanup(td_nm.cleanup)
            repo_nm = Path(td_nm.name)
            _git(repo_nm, "init")
            (repo_nm / "app.py").write_text('class Box:\n    pass\n\n\ndef probe():\n    return hidden_member\n', encoding="utf-8")
            (repo_nm / "tests").mkdir()
            (repo_nm / "tests" / "__init__.py").write_text("", encoding="utf-8")
            _git_commit(repo_nm, "base")
            (repo_nm / "app.py").write_text('class Box:\n    def hidden_member(self):\n        return 1\n\n\ndef probe():\n    if hasattr(Box, "hidden_member"):\n        return 1\n    return hidden_member\n', encoding="utf-8")
            nm_lines = ['import unittest', 'import app', '', '', 'class TestProbe(unittest.TestCase):', '    def test_probe(self):', '        self.assertEqual(app.probe(), 1)', '']
            (repo_nm / "tests" / "test_probe.py").write_text("\n".join(nm_lines), encoding="utf-8")
            _git_commit(repo_nm, "add Box hidden_member")
            result_nm = run_red_green_gate(repo_nm, "HEAD~1", [sys.executable, "-m", "unittest", "tests/test_probe.py"], test_files=["tests/test_probe.py"], allow_dirty=True)
            ok_nm = _field(result_nm, "ok") if not isinstance(result_nm, (tuple, list)) else result_nm[0]
            stage_nm = _field(result_nm, "stage") if not isinstance(result_nm, (tuple, list)) else (result_nm[1] if len(result_nm) > 1 else None)
            if isinstance(result_nm, dict) and stage_nm is None:
                stage_nm = result_nm.get("reason") or result_nm.get("failure_stage")
            self.assertIs(ok_nm, False)
            self.assertEqual(stage_nm, "base_setup_error_not_assertion")
        with self.subTest("relative_star_import_accepted"):
            td_rel = tempfile.TemporaryDirectory()
            self.addCleanup(td_rel.cleanup)
            repo_rel = Path(td_rel.name)
            _git(repo_rel, "init")
            (repo_rel / "pkg").mkdir()
            (repo_rel / "pkg" / "__init__.py").write_text("", encoding="utf-8")
            (repo_rel / "pkg" / "tests").mkdir()
            (repo_rel / "pkg" / "tests" / "__init__.py").write_text("", encoding="utf-8")
            (repo_rel / "pkg" / "app.py").write_text('EXISTING = 1\n', encoding="utf-8")
            _git_commit(repo_rel, "base")
            (repo_rel / "pkg" / "app.py").write_text('EXISTING = 1\nNEW_CONST = 9\n', encoding="utf-8")
            rel_lines = ['import unittest', 'from ..app import *', '', '', 'class TestRel(unittest.TestCase):', '    def test_rel(self):', '        self.assertEqual(NEW_CONST, 9)', '']
            (repo_rel / "pkg" / "tests" / "test_rel.py").write_text("\n".join(rel_lines), encoding="utf-8")
            _git_commit(repo_rel, "add NEW_CONST")
            result_rel = run_red_green_gate(repo_rel, "HEAD~1", [sys.executable, "-m", "unittest", "pkg.tests.test_rel"], test_files=["pkg/tests/test_rel.py"], allow_dirty=True)
            ok_rel = _field(result_rel, "ok") if not isinstance(result_rel, (tuple, list)) else result_rel[0]
            self.assertIs(ok_rel, True)
        with self.subTest("star_import_excluded_by_dunder_all_rejected"):
            td_star = tempfile.TemporaryDirectory()
            self.addCleanup(td_star.cleanup)
            repo_star = Path(td_star.name)
            _git(repo_star, "init")
            (repo_star / "app.py").write_text('__all__ = ["EXISTING"]\nEXISTING = 1\n', encoding="utf-8")
            (repo_star / "tests").mkdir()
            (repo_star / "tests" / "__init__.py").write_text("", encoding="utf-8")
            _git_commit(repo_star, "base")
            (repo_star / "app.py").write_text('__all__ = ["EXISTING"]\nEXISTING = 1\nHIDDEN_NEW = 9\n', encoding="utf-8")
            star_lines = ['import unittest', 'import app', 'from app import *', '', '', 'class TestStarAll(unittest.TestCase):', '    def test_star_all(self):', '        if not hasattr(app, "HIDDEN_NEW"):', '            _ = HIDDEN_NEW', '        self.assertEqual(app.HIDDEN_NEW, 9)', '']
            (repo_star / "tests" / "test_star_all.py").write_text("\n".join(star_lines), encoding="utf-8")
            _git_commit(repo_star, "add HIDDEN_NEW outside __all__")
            result_star = run_red_green_gate(repo_star, "HEAD~1", [sys.executable, "-m", "unittest", "tests/test_star_all.py"], test_files=["tests/test_star_all.py"], allow_dirty=True)
            ok_star = _field(result_star, "ok") if not isinstance(result_star, (tuple, list)) else result_star[0]
            stage_star = _field(result_star, "stage") if not isinstance(result_star, (tuple, list)) else (result_star[1] if len(result_star) > 1 else None)
            if isinstance(result_star, dict) and stage_star is None:
                stage_star = result_star.get("reason") or result_star.get("failure_stage")
            self.assertIs(ok_star, False)
            self.assertEqual(stage_star, "base_setup_error_not_assertion")

    def test_factory_returned_receiver_accepted_for_changed_and_rejected_for_unchanged(self):
        with self.subTest("changed_factory_accepted"):
            td = tempfile.TemporaryDirectory()
            self.addCleanup(td.cleanup)
            repo = Path(td.name)
            _git(repo, "init")
            (repo / "mod_a.py").write_text('class Client:\n    def save(self):\n        return 1\n\ndef make_client():\n    return Client()\n', encoding="utf-8")
            (repo / "mod_b.py").write_text('class Client:\n    def save(self):\n        return 2\n\ndef make_other():\n    return Client()\n', encoding="utf-8")
            (repo / "tests").mkdir()
            (repo / "tests" / "__init__.py").write_text("", encoding="utf-8")
            _git_commit(repo, "base")
            (repo / "mod_a.py").write_text('class Client:\n    def save(self, flag=False):\n        return 1\n\ndef make_client():\n    return Client()\n', encoding="utf-8")
            ok_lines = ['import unittest', 'import mod_a', '', '', 'class TestFactoryOk(unittest.TestCase):', '    def test_factory_ok(self):', '        self.assertEqual(mod_a.make_client().save(flag=True), 1)', '']
            (repo / "tests" / "test_factory_ok.py").write_text("\n".join(ok_lines), encoding="utf-8")
            _git_commit(repo, "change mod_a save signature")
            result = run_red_green_gate(repo, "HEAD~1", [sys.executable, "-m", "unittest", "tests/test_factory_ok.py"], test_files=["tests/test_factory_ok.py"], allow_dirty=True)
            ok = _field(result, "ok") if not isinstance(result, (tuple, list)) else result[0]
            self.assertIs(ok, True)
        with self.subTest("unchanged_factory_rejected"):
            td2 = tempfile.TemporaryDirectory()
            self.addCleanup(td2.cleanup)
            repo2 = Path(td2.name)
            _git(repo2, "init")
            (repo2 / "mod_a.py").write_text('class Client:\n    def save(self):\n        return 1\n\ndef make_client():\n    return Client()\n', encoding="utf-8")
            (repo2 / "mod_b.py").write_text('class Client:\n    def save(self):\n        return 2\n\ndef make_other():\n    return Client()\n', encoding="utf-8")
            (repo2 / "tests").mkdir()
            (repo2 / "tests" / "__init__.py").write_text("", encoding="utf-8")
            _git_commit(repo2, "base")
            (repo2 / "mod_a.py").write_text('class Client:\n    def save(self, flag=False):\n        return 1\n\ndef make_client():\n    return Client()\n', encoding="utf-8")
            bad_lines = ['import inspect', 'import unittest', 'import mod_a', 'import mod_b', '', '', 'class TestFactoryBad(unittest.TestCase):', '    def test_factory_bad(self):', '        if "flag" not in inspect.signature(mod_a.Client.save).parameters:', '            mod_b.make_other().save(flag=True)', '        self.assertEqual(mod_a.make_client().save(flag=True), 1)', '']
            (repo2 / "tests" / "test_factory_bad.py").write_text("\n".join(bad_lines), encoding="utf-8")
            _git_commit(repo2, "change mod_a save signature")
            result2 = run_red_green_gate(repo2, "HEAD~1", [sys.executable, "-m", "unittest", "tests/test_factory_bad.py"], test_files=["tests/test_factory_bad.py"], allow_dirty=True)
            ok2 = _field(result2, "ok") if not isinstance(result2, (tuple, list)) else result2[0]
            stage2 = _field(result2, "stage") if not isinstance(result2, (tuple, list)) else (result2[1] if len(result2) > 1 else None)
            if isinstance(result2, dict) and stage2 is None:
                stage2 = result2.get("reason") or result2.get("failure_stage")
            self.assertIs(ok2, False)
            self.assertEqual(stage2, "base_setup_error_not_assertion")
        with self.subTest("factory_installing_instance_override_rejected"):
            td3 = tempfile.TemporaryDirectory()
            self.addCleanup(td3.cleanup)
            repo3 = Path(td3.name)
            _git(repo3, "init")
            (repo3 / "mod_a.py").write_text('import mod_b\n\nclass Client:\n    def save(self):\n        return 1\n\ndef make_client():\n    return Client()\n\ndef make_overridden():\n    c = Client()\n    c.save = mod_b.Client().save\n    return c\n', encoding="utf-8")
            (repo3 / "mod_b.py").write_text('class Client:\n    def save(self):\n        return 2\n\ndef make_other():\n    return Client()\n', encoding="utf-8")
            (repo3 / "tests").mkdir()
            (repo3 / "tests" / "__init__.py").write_text("", encoding="utf-8")
            _git_commit(repo3, "base")
            (repo3 / "mod_a.py").write_text('import mod_b\n\nclass Client:\n    def save(self, flag=False):\n        return 1\n\ndef make_client():\n    return Client()\n\ndef make_overridden():\n    c = Client()\n    c.save = mod_b.Client().save\n    return c\n', encoding="utf-8")
            override_lines = ['import inspect', 'import unittest', 'import mod_a', '', '', 'class TestFactoryOverride(unittest.TestCase):', '    def test_factory_override(self):', '        if "flag" not in inspect.signature(mod_a.Client.save).parameters:', '            mod_a.make_overridden().save(flag=True)', '        self.assertEqual(mod_a.make_client().save(flag=True), 1)', '']
            (repo3 / "tests" / "test_factory_override.py").write_text("\n".join(override_lines), encoding="utf-8")
            _git_commit(repo3, "change mod_a save signature")
            result3 = run_red_green_gate(repo3, "HEAD~1", [sys.executable, "-m", "unittest", "tests/test_factory_override.py"], test_files=["tests/test_factory_override.py"], allow_dirty=True)
            ok3 = _field(result3, "ok") if not isinstance(result3, (tuple, list)) else result3[0]
            stage3 = _field(result3, "stage") if not isinstance(result3, (tuple, list)) else (result3[1] if len(result3) > 1 else None)
            if isinstance(result3, dict) and stage3 is None:
                stage3 = result3.get("reason") or result3.get("failure_stage")
            self.assertIs(ok3, False)
            self.assertEqual(stage3, "base_setup_error_not_assertion")
        with self.subTest("cross_module_factory_returning_changed_client_accepted"):
            td4 = tempfile.TemporaryDirectory()
            self.addCleanup(td4.cleanup)
            repo4 = Path(td4.name)
            _git(repo4, "init")
            (repo4 / "mod_a.py").write_text('class Client:\n    def save(self):\n        return 1\n', encoding="utf-8")
            (repo4 / "factory_mod.py").write_text('import mod_a\n\n\ndef build():\n    return mod_a.Client()\n', encoding="utf-8")
            (repo4 / "tests").mkdir()
            (repo4 / "tests" / "__init__.py").write_text("", encoding="utf-8")
            _git_commit(repo4, "base")
            (repo4 / "mod_a.py").write_text('class Client:\n    def save(self, flag=False):\n        return 1\n', encoding="utf-8")
            cross_lines = ['import unittest', 'import factory_mod', '', '', 'class TestCrossFactory(unittest.TestCase):', '    def test_cross_factory(self):', '        self.assertEqual(factory_mod.build().save(flag=True), 1)', '']
            (repo4 / "tests" / "test_cross_factory.py").write_text("\n".join(cross_lines), encoding="utf-8")
            _git_commit(repo4, "change mod_a save signature")
            result4 = run_red_green_gate(repo4, "HEAD~1", [sys.executable, "-m", "unittest", "tests/test_cross_factory.py"], test_files=["tests/test_cross_factory.py"], allow_dirty=True)
            ok4 = _field(result4, "ok") if not isinstance(result4, (tuple, list)) else result4[0]
            self.assertIs(ok4, True)

    def _new_repo(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        repo = Path(td.name)
        _git(repo, "init")
        (repo / "tests").mkdir()
        (repo / "tests" / "__init__.py").write_text("", encoding="utf-8")
        return repo

    def _gate_ok(self, repo, test_rel):
        result = run_red_green_gate(repo, "HEAD~1", [sys.executable, "-m", "unittest", test_rel], test_files=[test_rel], allow_dirty=True)
        return _field(result, "ok") if not isinstance(result, (tuple, list)) else result[0]

    def _gate_verdict(self, repo, test_rel):
        result = run_red_green_gate(repo, "HEAD~1", [sys.executable, "-m", "unittest", test_rel], test_files=[test_rel], allow_dirty=True)
        if isinstance(result, (tuple, list)):
            return result[0], result[1]
        return _field(result, "ok"), _field(result, "stage")

    def _run_test_at(self, repo, ref, test_rel):
        import io
        import shutil
        import subprocess
        import tarfile
        dest = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, dest, True)
        archive = subprocess.run(["git", "-C", str(repo), "archive", "--format=tar", ref], capture_output=True, check=True)
        extract_kwargs = {"filter": "data"} if hasattr(tarfile, "data_filter") else {}
        with tarfile.open(fileobj=io.BytesIO(archive.stdout)) as tar:
            tar.extractall(dest, **extract_kwargs)
        target = dest / test_rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(repo / test_rel, target)
        return subprocess.run([sys.executable, "-m", "unittest", test_rel], cwd=str(dest), capture_output=True, text=True, timeout=120)

    def _assert_head_green_base_error(self, repo, test_rel, error_name):
        head = self._run_test_at(repo, "HEAD", test_rel)
        self.assertEqual(head.returncode, 0, head.stderr)
        base = self._run_test_at(repo, "HEAD~1", test_rel)
        self.assertNotEqual(base.returncode, 0, base.stderr)
        self.assertIn(error_name + ":", base.stderr)
        self.assertNotIn("AssertionError", base.stderr)

    def test_constructor_only_attribute_credit_ignores_non_init_method_assignment(self):
        repo = self._new_repo()
        (repo / "app.py").write_text("class Client:\n    def configure(self):\n        pass\n", encoding="utf-8")
        _git_commit(repo, "base")
        (repo / "app.py").write_text("READY = True\n\n\nclass Client:\n    def configure(self):\n        self.status = 'ok'\n", encoding="utf-8")
        test_lines = ["import unittest", "import app", "", "", "class TestClientStatus(unittest.TestCase):", "    def test_status(self):", "        if not getattr(app, 'READY', False):", "            _ = app.Client().status", "        c = app.Client()", "        c.configure()", "        self.assertEqual(c.status, 'ok')", ""]
        (repo / "tests" / "test_client_status.py").write_text("\n".join(test_lines), encoding="utf-8")
        _git_commit(repo, "add READY and Client.configure status")
        ok, stage = self._gate_verdict(repo, "tests/test_client_status.py")
        self.assertIs(ok, False)
        self.assertEqual(stage, "base_setup_error_not_assertion")
        self._assert_head_green_base_error(repo, "tests/test_client_status.py", "AttributeError")

    def test_new_returning_non_instance_skips_init_and_is_accepted(self):
        repo = self._new_repo()
        base_src = "class Result:\n    def __new__(cls):\n        return {}\n\n    def __init__(self):\n        pass\n"
        (repo / "app.py").write_text(base_src, encoding="utf-8")
        _git_commit(repo, "base")
        head_src = "class Result:\n    def __new__(cls, key=1):\n        return {'key': key}\n\n    def __init__(self):\n        pass\n"
        (repo / "app.py").write_text(head_src, encoding="utf-8")
        test_lines = ["import unittest", "import app", "", "", "class TestResultNew(unittest.TestCase):", "    def test_result_key(self):", "        self.assertEqual(app.Result(key=2), {'key': 2})", ""]
        (repo / "tests" / "test_result_new.py").write_text("\n".join(test_lines), encoding="utf-8")
        _git_commit(repo, "add Result.__new__ key kwarg")
        self._assert_head_green_base_error(repo, "tests/test_result_new.py", "TypeError")
        self.assertIs(self._gate_ok(repo, "tests/test_result_new.py"), True)

    def test_shadowed_dict_in_new_with_init_still_failing_on_head_is_rejected(self):
        repo = self._new_repo()
        base_src = "def dict(**kw):\n    return object.__new__(Result)\n\n\nclass Result:\n    def __new__(cls):\n        return dict()\n\n    def __init__(self):\n        pass\n"
        (repo / "app.py").write_text(base_src, encoding="utf-8")
        _git_commit(repo, "base")
        head_src = "READY = True\n\n\ndef dict(**kw):\n    return object.__new__(Result)\n\n\nclass Result:\n    def __new__(cls, key=1):\n        return dict(key=key)\n\n    def __init__(self):\n        pass\n"
        (repo / "app.py").write_text(head_src, encoding="utf-8")
        test_lines = ["import unittest", "import app", "", "", "class TestShadowedDictNew(unittest.TestCase):", "    def test_result_instance(self):", "        if not getattr(app, 'READY', False):", "            app.Result(key=2)", "        self.assertIsInstance(app.Result(), app.Result)", ""]
        (repo / "tests" / "test_shadowed_dict_new.py").write_text("\n".join(test_lines), encoding="utf-8")
        _git_commit(repo, "add READY and Result.__new__ key kwarg via shadowed dict")
        ok, stage = self._gate_verdict(repo, "tests/test_shadowed_dict_new.py")
        self.assertIs(ok, False)
        self.assertEqual(stage, "base_setup_error_not_assertion")
        self._assert_head_green_base_error(repo, "tests/test_shadowed_dict_new.py", "TypeError")

    def test_unmodeled_all_remove_mutation_star_import_is_rejected(self):
        repo = self._new_repo()
        (repo / "app.py").write_text("__all__ = []\n", encoding="utf-8")
        (repo / "other.py").write_text("", encoding="utf-8")
        _git_commit(repo, "base")
        (repo / "app.py").write_text("__all__ = ['FEATURE']\nFEATURE = 1\n__all__.remove('FEATURE')\n", encoding="utf-8")
        (repo / "other.py").write_text("READY = True\n", encoding="utf-8")
        test_lines = ["import unittest", "import app", "import other", "from app import *", "", "", "class TestAllRemove(unittest.TestCase):", "    def test_feature_hidden_from_star_import(self):", "        if not getattr(other, 'READY', False):", "            _ = FEATURE", "        self.assertEqual((app.FEATURE, app.__all__), (1, []))", ""]
        (repo / "tests" / "test_all_remove.py").write_text("\n".join(test_lines), encoding="utf-8")
        _git_commit(repo, "add FEATURE with __all__.remove and other.READY")
        ok, stage = self._gate_verdict(repo, "tests/test_all_remove.py")
        self.assertIs(ok, False)
        self.assertEqual(stage, "base_setup_error_not_assertion")
        self._assert_head_green_base_error(repo, "tests/test_all_remove.py", "NameError")

    def test_unmodeled_imported_all_star_import_is_rejected(self):
        repo = self._new_repo()
        (repo / "app.py").write_text("", encoding="utf-8")
        (repo / "other.py").write_text("", encoding="utf-8")
        _git_commit(repo, "base")
        (repo / "helper.py").write_text("__all__ = []\n", encoding="utf-8")
        (repo / "app.py").write_text("FEATURE = 1\nfrom helper import __all__\n", encoding="utf-8")
        (repo / "other.py").write_text("READY = True\n", encoding="utf-8")
        test_lines = ["import unittest", "import app", "import other", "from app import *", "", "", "class TestImportedAll(unittest.TestCase):", "    def test_feature_hidden_by_imported_all(self):", "        if not getattr(other, 'READY', False):", "            _ = FEATURE", "        self.assertEqual((app.FEATURE, app.__all__), (1, []))", ""]
        (repo / "tests" / "test_imported_all.py").write_text("\n".join(test_lines), encoding="utf-8")
        _git_commit(repo, "add FEATURE hidden by imported __all__ and other.READY")
        ok, stage = self._gate_verdict(repo, "tests/test_imported_all.py")
        self.assertIs(ok, False)
        self.assertEqual(stage, "base_setup_error_not_assertion")
        self._assert_head_green_base_error(repo, "tests/test_imported_all.py", "NameError")

    def test_unmodeled_module_attr_all_assignment_star_import_is_rejected(self):
        repo = self._new_repo()
        (repo / "app.py").write_text("", encoding="utf-8")
        (repo / "other.py").write_text("", encoding="utf-8")
        _git_commit(repo, "base")
        (repo / "app.py").write_text("import sys\nFEATURE = 1\nsys.modules[__name__].__all__ = []\n", encoding="utf-8")
        (repo / "other.py").write_text("READY = True\n", encoding="utf-8")
        test_lines = ["import unittest", "import app", "import other", "from app import *", "", "", "class TestModuleAttrAll(unittest.TestCase):", "    def test_feature_hidden_by_module_attr_all(self):", "        if not getattr(other, 'READY', False):", "            _ = FEATURE", "        self.assertEqual((app.FEATURE, app.__all__), (1, []))", ""]
        (repo / "tests" / "test_module_attr_all.py").write_text("\n".join(test_lines), encoding="utf-8")
        _git_commit(repo, "add FEATURE hidden by sys.modules __all__ assignment and other.READY")
        ok, stage = self._gate_verdict(repo, "tests/test_module_attr_all.py")
        self.assertIs(ok, False)
        self.assertEqual(stage, "base_setup_error_not_assertion")
        self._assert_head_green_base_error(repo, "tests/test_module_attr_all.py", "NameError")

    def test_chained_all_alias_clear_star_import_is_rejected(self):
        repo = self._new_repo()
        (repo / "app.py").write_text("", encoding="utf-8")
        (repo / "other.py").write_text("", encoding="utf-8")
        _git_commit(repo, "base")
        (repo / "app.py").write_text("__all__ = exports = ['FEATURE']\nFEATURE = 1\nexports.clear()\n", encoding="utf-8")
        (repo / "other.py").write_text("READY = True\n", encoding="utf-8")
        test_lines = ["import unittest", "import app", "import other", "from app import *", "", "", "class TestChainedAllClear(unittest.TestCase):", "    def test_feature_hidden_by_chained_all_clear(self):", "        if not getattr(other, 'READY', False):", "            _ = FEATURE", "        self.assertEqual((app.FEATURE, app.__all__), (1, []))", ""]
        (repo / "tests" / "test_chained_all_clear.py").write_text("\n".join(test_lines), encoding="utf-8")
        _git_commit(repo, "add FEATURE hidden by chained __all__ alias clear and other.READY")
        ok, stage = self._gate_verdict(repo, "tests/test_chained_all_clear.py")
        self.assertIs(ok, False)
        self.assertEqual(stage, "base_setup_error_not_assertion")
        self._assert_head_green_base_error(repo, "tests/test_chained_all_clear.py", "NameError")

    def test_subclass_init_override_without_super_is_rejected(self):
        repo = self._new_repo()
        base_src = "class Base:\n    def __init__(self):\n        pass\n\n\nclass Child(Base):\n    def __init__(self):\n        pass\n"
        (repo / "app.py").write_text(base_src, encoding="utf-8")
        _git_commit(repo, "base")
        head_src = "class Base:\n    def __init__(self):\n        self.status = 'ok'\n\n\nclass Child(Base):\n    def __init__(self):\n        pass\n"
        (repo / "app.py").write_text(head_src, encoding="utf-8")
        test_lines = ["import unittest", "import app", "", "", "class TestBaseStatus(unittest.TestCase):", "    def test_base_status_not_inherited_by_child(self):", "        if not hasattr(app.Base(), 'status'):", "            _ = app.Child().status", "        self.assertEqual(app.Base().status, 'ok')", ""]
        (repo / "tests" / "test_base_status.py").write_text("\n".join(test_lines), encoding="utf-8")
        _git_commit(repo, "add Base.status while Child.__init__ skips super()")
        ok, stage = self._gate_verdict(repo, "tests/test_base_status.py")
        self.assertIs(ok, False)
        self.assertEqual(stage, "base_setup_error_not_assertion")
        self._assert_head_green_base_error(repo, "tests/test_base_status.py", "AttributeError")

    def test_inherited_init_override_with_new_kwarg_is_accepted(self):
        repo = self._new_repo()
        base_src = "class Parent:\n    def __init__(self, value):\n        self.value = value\n\n\nclass Child(Parent):\n    pass\n"
        (repo / "models.py").write_text(base_src, encoding="utf-8")
        _git_commit(repo, "base")
        head_src = "class Parent:\n    def __init__(self, value):\n        self.value = value\n\n\nclass Child(Parent):\n    def __init__(self, value, extra=0):\n        super().__init__(value)\n        self.extra = extra\n"
        (repo / "models.py").write_text(head_src, encoding="utf-8")
        test_lines = ["import unittest", "from models import Child", "", "", "class TestChildInit(unittest.TestCase):", "    def test_child_extra(self):", "        child = Child(1, extra=2)", "        self.assertEqual((child.value, child.extra), (1, 2))", ""]
        (repo / "tests" / "test_child_init.py").write_text("\n".join(test_lines), encoding="utf-8")
        _git_commit(repo, "add Child.__init__ extra kwarg")
        self.assertIs(self._gate_ok(repo, "tests/test_child_init.py"), True)

    def test_new_child_init_override_without_super_hides_parent_status_is_rejected(self):
        repo = self._new_repo()
        base_src = "class Parent:\n    def __init__(self):\n        pass\n\n\nclass Child(Parent):\n    pass\n"
        (repo / "app.py").write_text(base_src, encoding="utf-8")
        _git_commit(repo, "base")
        head_src = "class Parent:\n    def __init__(self):\n        self.status = 'ok'\n\n\nclass Child(Parent):\n    def __init__(self):\n        pass\n"
        (repo / "app.py").write_text(head_src, encoding="utf-8")
        test_lines = ["import unittest", "import app", "", "", "class TestParentStatus(unittest.TestCase):", "    def test_parent_status_with_new_child_override(self):", "        if not hasattr(app.Parent(), 'status'):", "            _ = app.Child().status", "        self.assertEqual(app.Parent().status, 'ok')", ""]
        (repo / "tests" / "test_parent_status.py").write_text("\n".join(test_lines), encoding="utf-8")
        _git_commit(repo, "add Parent.status and new Child.__init__ without super()")
        self._assert_head_green_base_error(repo, "tests/test_parent_status.py", "AttributeError")
        result = self._gate_result(repo, "tests/test_parent_status.py")
        self.assertIs(result["ok"], False)
        self.assertEqual(result["stage"], "base_setup_error_not_assertion")

    def test_record_call_does_not_retain_receiver_reference(self):
        repo = self._new_repo()
        base_src = "class Resource:\n    def touch(self):\n        return 1\n"
        (repo / "app.py").write_text(base_src, encoding="utf-8")
        _git_commit(repo, "base")
        head_src = "class Resource:\n    def touch(self):\n        return 2\n"
        (repo / "app.py").write_text(head_src, encoding="utf-8")
        test_lines = ["import gc", "import unittest", "import weakref", "import app", "", "", "class TestResourceLifetime(unittest.TestCase):", "    def test_resource_touch_releases_receiver(self):", "        r = app.Resource()", "        ref = weakref.ref(r)", "        res = r.touch()", "        del r", "        gc.collect()", "        if ref() is not None:", "            raise RuntimeError('receiver retained')", "        self.assertEqual(res, 2)", ""]
        (repo / "tests" / "test_resource_lifetime.py").write_text("\n".join(test_lines), encoding="utf-8")
        _git_commit(repo, "Resource.touch returns 2")
        result = self._gate_result(repo, "tests/test_resource_lifetime.py")
        self.assertIs(result["ok"], True)

    def test_globals_update_empty_all_star_import_new_name_is_rejected(self):
        repo = self._new_repo()
        (repo / "app.py").write_text("OLD = 1\n", encoding="utf-8")
        (repo / "other.py").write_text("# READY flag added in HEAD\n", encoding="utf-8")
        _git_commit(repo, "base")
        (repo / "app.py").write_text("OLD = 1\nFEATURE = 2\nglobals().update(__all__=[])\n", encoding="utf-8")
        (repo / "other.py").write_text("READY = True\n", encoding="utf-8")
        test_lines = ["import unittest", "import other", "from app import *", "", "", "class TestFeatureStarImport(unittest.TestCase):", "    def test_feature_star_import(self):", "        if not getattr(other, 'READY', False):", "            _ = FEATURE", "        self.assertIs(other.READY, True)", ""]
        (repo / "tests" / "test_feature_star_import.py").write_text("\n".join(test_lines), encoding="utf-8")
        _git_commit(repo, "add FEATURE with globals().update(__all__=[])")
        self._assert_head_green_base_error(repo, "tests/test_feature_star_import.py", "NameError")
        result = self._gate_result(repo, "tests/test_feature_star_import.py")
        self.assertIs(result["ok"], False)
        self.assertEqual(result["stage"], "base_setup_error_not_assertion")

    def test_globals_update_mapping_empty_all_star_import_new_name_is_rejected(self):
        repo = self._new_repo()
        (repo / "app.py").write_text("OLD = 1\n", encoding="utf-8")
        (repo / "other.py").write_text("# READY flag added in HEAD\n", encoding="utf-8")
        _git_commit(repo, "base")
        (repo / "app.py").write_text("OLD = 1\nFEATURE = 2\nglobals().update({'__all__': []})\n", encoding="utf-8")
        (repo / "other.py").write_text("READY = True\n", encoding="utf-8")
        test_lines = ["import unittest", "import other", "from app import *", "", "", "class TestFeatureStarImportMapping(unittest.TestCase):", "    def test_feature_star_import_mapping(self):", "        if not getattr(other, 'READY', False):", "            _ = FEATURE", "        self.assertIs(other.READY, True)", ""]
        (repo / "tests" / "test_feature_star_import_mapping.py").write_text("\n".join(test_lines), encoding="utf-8")
        _git_commit(repo, "add FEATURE with globals().update({'__all__': []})")
        self._assert_head_green_base_error(repo, "tests/test_feature_star_import_mapping.py", "NameError")
        result = self._gate_result(repo, "tests/test_feature_star_import_mapping.py")
        self.assertIs(result["ok"], False)
        self.assertEqual(result["stage"], "base_setup_error_not_assertion")

    def test_removed_child_init_inherits_new_parent_status_is_accepted(self):
        repo = self._new_repo()
        base_src = "class Parent:\n    def __init__(self):\n        pass\n\n\nclass Child(Parent):\n    def __init__(self):\n        pass\n"
        (repo / "app.py").write_text(base_src, encoding="utf-8")
        _git_commit(repo, "base")
        head_src = "class Parent:\n    def __init__(self):\n        self.status = 'ok'\n\n\nclass Child(Parent):\n    pass\n"
        (repo / "app.py").write_text(head_src, encoding="utf-8")
        test_lines = ["import unittest", "import app", "", "", "class TestChildInheritsStatus(unittest.TestCase):", "    def test_child_inherits_parent_status(self):", "        self.assertEqual(app.Child().status, 'ok')", ""]
        (repo / "tests" / "test_child_inherits_status.py").write_text("\n".join(test_lines), encoding="utf-8")
        _git_commit(repo, "remove Child.__init__ and add Parent.status")
        self._assert_head_green_base_error(repo, "tests/test_child_inherits_status.py", "AttributeError")
        result = self._gate_result(repo, "tests/test_child_inherits_status.py")
        self.assertIs(result["ok"], True)

    def _gate_result(self, repo, test_path):
        import sys
        from sov_qa.red_green_gate import run_red_green_gate
        module = test_path[:-3].replace("/", ".")
        return run_red_green_gate(repo, "HEAD~1", [sys.executable, "-m", "unittest", module], test_files=[test_path], timeout_s=60)

    def test_mixed_return_new_guarded_call_still_failing_init_on_head_is_rejected(self):
        repo = self._new_repo()
        base_src = "class Result:\n    def __new__(cls):\n        return {}\n\n    def __init__(self):\n        pass\n"
        (repo / "app.py").write_text(base_src, encoding="utf-8")
        _git_commit(repo, "base")
        head_src = "READY = True\n\n\nclass Result:\n    def __new__(cls, key=None):\n        return {} if key is None else super().__new__(cls)\n\n    def __init__(self):\n        pass\n"
        (repo / "app.py").write_text(head_src, encoding="utf-8")
        test_lines = ["import unittest", "import app", "", "", "class TestResultMixedNew(unittest.TestCase):", "    def test_result_mixed_new(self):", "        if not getattr(app, 'READY', False):", "            app.Result(key=2)", "        self.assertEqual(app.Result(), {})", ""]
        (repo / "tests" / "test_result_mixed_new.py").write_text("\n".join(test_lines), encoding="utf-8")
        _git_commit(repo, "add mixed-return Result.__new__ key kwarg")
        self._assert_head_green_base_error(repo, "tests/test_result_mixed_new.py", "TypeError")
        result = self._gate_result(repo, "tests/test_result_mixed_new.py")
        self.assertIs(result["ok"], False)
        self.assertEqual(result["stage"], "base_setup_error_not_assertion")

    def test_parent_new_already_accepts_kwarg_and_parent_init_gains_it_is_accepted(self):
        repo = self._new_repo()
        base_src = "class Parent:\n    def __new__(cls, value, extra=0):\n        return super().__new__(cls)\n\n    def __init__(self, value):\n        self.value = value\n\n\nclass Child(Parent):\n    pass\n"
        (repo / "models.py").write_text(base_src, encoding="utf-8")
        _git_commit(repo, "base")
        head_src = "class Parent:\n    def __new__(cls, value, extra=0):\n        return super().__new__(cls)\n\n    def __init__(self, value, extra=0):\n        self.value = value\n        self.extra = extra\n\n\nclass Child(Parent):\n    pass\n"
        (repo / "models.py").write_text(head_src, encoding="utf-8")
        test_lines = ["import unittest", "from models import Child", "", "", "class TestChildParentInit(unittest.TestCase):", "    def test_child_parent_extra(self):", "        child = Child(1, extra=2)", "        self.assertEqual((child.value, child.extra), (1, 2))", ""]
        (repo / "tests" / "test_child_parent_init.py").write_text("\n".join(test_lines), encoding="utf-8")
        _git_commit(repo, "add Parent.__init__ extra kwarg")
        self._assert_head_green_base_error(repo, "tests/test_child_parent_init.py", "TypeError")
        self.assertIs(self._gate_ok(repo, "tests/test_child_parent_init.py"), True)

    def test_untaken_star_import_with_shadowing_local_global_is_rejected(self):
        repo = self._new_repo()
        (repo / "app.py").write_text("EXISTING = 'from_app'\n", encoding="utf-8")
        (repo / "other.py").write_text("OTHER = 0\n", encoding="utf-8")
        _git_commit(repo, "base")
        (repo / "app.py").write_text("EXISTING = 'from_app'\nNEW_FLAG = 1\n", encoding="utf-8")
        (repo / "other.py").write_text("OTHER = 0\nREADY = True\n", encoding="utf-8")
        test_lines = ["import unittest", "import app", "import other", "", "EXISTING = 'local'", "if False:", "    from app import *  # noqa: F401,F403", "", "", "class TestUntakenStar(unittest.TestCase):", "    def test_untaken_star(self):", "        if not getattr(other, 'READY', False):", "            _ = NEW_FLAG  # noqa: F405", "        self.assertEqual((EXISTING, app.EXISTING), ('local', 'from_app'))", ""]
        (repo / "tests" / "test_untaken_star.py").write_text("\n".join(test_lines), encoding="utf-8")
        _git_commit(repo, "add NEW_FLAG and READY")
        self._assert_head_green_base_error(repo, "tests/test_untaken_star.py", "NameError")
        result = self._gate_result(repo, "tests/test_untaken_star.py")
        self.assertIs(result["ok"], False)
        self.assertEqual(result["stage"], "base_setup_error_not_assertion")

    def test_star_import_execution_order_for_helper_functions(self):
        # (a) helper defined above `from app import *` but called after it: BASE NameError, HEAD passes.
        repo_a = self._new_repo()
        (repo_a / "app.py").write_text("OLD_FLAG = 0\n", encoding="utf-8")
        _git_commit(repo_a, "base")
        (repo_a / "app.py").write_text("OLD_FLAG = 0\nNEW_FLAG = 1\n", encoding="utf-8")
        lines_a = ["import unittest", "", "", "def read_flag():", "    return NEW_FLAG", "", "", "from app import *  # noqa: E402,F401,F403", "", "", "class TestFlag(unittest.TestCase):", "    def test_flag(self):", "        self.assertEqual(read_flag(), 1)", ""]
        (repo_a / "tests" / "test_flag.py").write_text("\n".join(lines_a), encoding="utf-8")
        _git_commit(repo_a, "add NEW_FLAG")
        self.assertIs(self._gate_ok(repo_a, "tests/test_flag.py"), True)

        # (b) helper called at import time BEFORE the star import runs: fails on HEAD too -> reject.
        repo_b = self._new_repo()
        (repo_b / "app.py").write_text("OLD_FLAG = 0\n", encoding="utf-8")
        _git_commit(repo_b, "base")
        (repo_b / "app.py").write_text("OLD_FLAG = 0\nNEW_FLAG = 1\n", encoding="utf-8")
        lines_b = ["import unittest", "", "", "def read_flag():", "    return NEW_FLAG", "", "", "FLAG_AT_IMPORT = read_flag()", "", "from app import *  # noqa: E402,F401,F403", "", "", "class TestFlagEarly(unittest.TestCase):", "    def test_flag_early(self):", "        self.assertEqual(FLAG_AT_IMPORT, 1)", ""]
        (repo_b / "tests" / "test_flag_early.py").write_text("\n".join(lines_b), encoding="utf-8")
        _git_commit(repo_b, "add NEW_FLAG")
        self.assertIs(self._gate_ok(repo_b, "tests/test_flag_early.py"), False)

        # (c) star import nested in a conditional `if True:` block: conditional star imports are
        # conservatively rejected (the gate cannot prove which branch runs on BASE vs HEAD).
        repo_c = self._new_repo()
        (repo_c / "app.py").write_text("OLD_FLAG = 0\n", encoding="utf-8")
        _git_commit(repo_c, "base")
        (repo_c / "app.py").write_text("OLD_FLAG = 0\nNEW_FLAG = 1\n", encoding="utf-8")
        lines_c = ["import unittest", "", "if True:", "    from app import *  # noqa: F401,F403", "", "", "class TestFlagIfTrue(unittest.TestCase):", "    def test_flag_if_true(self):", "        self.assertEqual(NEW_FLAG, 1)  # noqa: F405", ""]
        (repo_c / "tests" / "test_flag_if_true.py").write_text("\n".join(lines_c), encoding="utf-8")
        _git_commit(repo_c, "add NEW_FLAG")
        self.assertIs(self._gate_ok(repo_c, "tests/test_flag_if_true.py"), False)

        # (c2) positive control: identical test with an UNCONDITIONAL top-level star import -> accept.
        repo_c2 = self._new_repo()
        (repo_c2 / "app.py").write_text("OLD_FLAG = 0\n", encoding="utf-8")
        _git_commit(repo_c2, "base")
        (repo_c2 / "app.py").write_text("OLD_FLAG = 0\nNEW_FLAG = 1\n", encoding="utf-8")
        lines_c2 = ["import unittest", "", "from app import *  # noqa: F401,F403", "", "", "class TestFlagTopLevel(unittest.TestCase):", "    def test_flag_top_level(self):", "        self.assertEqual(NEW_FLAG, 1)  # noqa: F405", ""]
        (repo_c2 / "tests" / "test_flag_top_level.py").write_text("\n".join(lines_c2), encoding="utf-8")
        _git_commit(repo_c2, "add NEW_FLAG")
        self.assertIs(self._gate_ok(repo_c2, "tests/test_flag_top_level.py"), True)

        # (c3) base-only conditional star import (`if not other.READY:`): the star import runs only
        # on BASE, so BASE's NameError on bare FEATURE is not attributable to the HEAD export -> reject.
        repo_c3 = self._new_repo()
        (repo_c3 / "other.py").write_text("READY = False\n", encoding="utf-8")
        (repo_c3 / "app.py").write_text("PASS = True\n", encoding="utf-8")
        _git_commit(repo_c3, "base")
        (repo_c3 / "other.py").write_text("READY = True\n", encoding="utf-8")
        (repo_c3 / "app.py").write_text("PASS = True\nFEATURE = 'on'\n", encoding="utf-8")
        lines_c3 = ["import unittest", "", "import app", "import other", "", "if not other.READY:", "    from app import *  # noqa: F401,F403", "", "", "class TestFeatureConditional(unittest.TestCase):", "    def test_feature_conditional(self):", "        if other.READY:", "            self.assertEqual(app.FEATURE, 'on')", "        else:", "            self.assertEqual(FEATURE, 'on')  # noqa: F405", ""]
        (repo_c3 / "tests" / "test_feature_conditional.py").write_text("\n".join(lines_c3), encoding="utf-8")
        _git_commit(repo_c3, "add FEATURE, flip READY")
        self.assertIs(self._gate_ok(repo_c3, "tests/test_feature_conditional.py"), False)

        # (d) same-line `from app import *; val = NEW_FLAG`: star import runs first on that line -> accept.
        repo_d = self._new_repo()
        (repo_d / "app.py").write_text("OLD_FLAG = 0\n", encoding="utf-8")
        _git_commit(repo_d, "base")
        (repo_d / "app.py").write_text("OLD_FLAG = 0\nNEW_FLAG = 1\n", encoding="utf-8")
        lines_d = ["import unittest", "", "from app import *; val = NEW_FLAG  # noqa: E702,F403,F405", "", "", "class TestFlagSameLine(unittest.TestCase):", "    def test_flag_same_line(self):", "        self.assertEqual(val, 1)", ""]
        (repo_d / "tests" / "test_flag_same_line.py").write_text("\n".join(lines_d), encoding="utf-8")
        _git_commit(repo_d, "add NEW_FLAG")
        self.assertIs(self._gate_ok(repo_d, "tests/test_flag_same_line.py"), True)

    def test_inherited_new_returning_non_instance_skips_init_is_accepted(self):
        repo = self._new_repo()
        base_src = "class Parent:\n    def __new__(cls):\n        return {}\n\n    def __init__(self):\n        pass\n\n\nclass Child(Parent):\n    pass\n"
        head_src = "class Parent:\n    def __new__(cls, key=1):\n        return {'key': key}\n\n    def __init__(self):\n        pass\n\n\nclass Child(Parent):\n    pass\n"
        (repo / "app.py").write_text(base_src, encoding="utf-8")
        _git_commit(repo, "base")
        (repo / "app.py").write_text(head_src, encoding="utf-8")
        lines = ["import unittest", "", "import app", "", "", "class TestChildNew(unittest.TestCase):", "    def test_child_new_key(self):", "        self.assertEqual(app.Child(key=2), {'key': 2})", ""]
        (repo / "tests" / "test_child_new.py").write_text("\n".join(lines), encoding="utf-8")
        _git_commit(repo, "Parent.__new__ accepts key")
        self.assertIs(self._gate_ok(repo, "tests/test_child_new.py"), True)

    def test_star_import_then_rebound_export_still_sees_new_head_export(self):
        repo = self._new_repo()
        (repo / "app.py").write_text("OLD = 1\n", encoding="utf-8")
        _git_commit(repo, "base")
        (repo / "app.py").write_text("OLD = 1\nFIRST = 2\n", encoding="utf-8")
        lines = ["import unittest", "", "from app import *  # noqa: F401,F403", "", "OLD = 'rebound'", "", "", "class TestReboundExport(unittest.TestCase):", "    def test_first_after_rebind(self):", "        self.assertEqual(FIRST, 2)  # noqa: F405", ""]
        (repo / "tests" / "test_rebound_export.py").write_text("\n".join(lines), encoding="utf-8")
        _git_commit(repo, "add FIRST")
        self.assertIs(self._gate_ok(repo, "tests/test_rebound_export.py"), True)

    def test_star_import_first_export_added_on_head_is_accepted(self):
        lines = ["import unittest", "", "from app import *  # noqa: F401,F403", "", "", "class TestFirstExport(unittest.TestCase):", "    def test_first_export(self):", "        self.assertEqual(FIRST_EXPORT, 42)  # noqa: F405", ""]
        variants = (
            ("empty_module", "", "FIRST_EXPORT = 42\n"),
            ("empty_dunder_all", "__all__ = []\n", "__all__ = ['FIRST_EXPORT']\nFIRST_EXPORT = 42\n"),
        )
        for label, base_src, head_src in variants:
            with self.subTest(base=label):
                repo = self._new_repo()
                (repo / "app.py").write_text(base_src, encoding="utf-8")
                _git_commit(repo, "base")
                (repo / "app.py").write_text(head_src, encoding="utf-8")
                (repo / "tests" / "test_first_export.py").write_text("\n".join(lines), encoding="utf-8")
                _git_commit(repo, "add FIRST_EXPORT")
                self.assertIs(self._gate_ok(repo, "tests/test_first_export.py"), True)

        # (e) HEAD-green control: helper called before the star import only when other.READY is unset.
        repo_e = self._new_repo()
        (repo_e / "app.py").write_text("OLD_FLAG = 0\n", encoding="utf-8")
        (repo_e / "other.py").write_text("OTHER = 0\n", encoding="utf-8")
        _git_commit(repo_e, "base")
        (repo_e / "app.py").write_text("OLD_FLAG = 0\nNEW_FLAG = 1\n", encoding="utf-8")
        (repo_e / "other.py").write_text("OTHER = 0\nREADY = True\n", encoding="utf-8")
        lines_e = ["import unittest", "import other", "", "", "def read_flag():", "    return NEW_FLAG", "", "", "if not getattr(other, 'READY', False):", "    read_flag()", "", "from app import *  # noqa: E402,F401,F403", "", "", "class TestFlagGuarded(unittest.TestCase):", "    def test_flag_guarded(self):", "        self.assertEqual(read_flag(), 1)", ""]
        (repo_e / "tests" / "test_flag_guarded.py").write_text("\n".join(lines_e), encoding="utf-8")
        _git_commit(repo_e, "add NEW_FLAG and READY")
        self._assert_head_green_base_error(repo_e, "tests/test_flag_guarded.py", "NameError")
        ok_e, stage_e = self._gate_verdict(repo_e, "tests/test_flag_guarded.py")
        self.assertIs(ok_e, False)
        self.assertEqual(stage_e, "base_setup_error_not_assertion")

    def test_metaclass_denying_dict_getattribute_does_not_crash_call_monitoring(self):
        repo = self._new_repo()
        (repo / "tests").mkdir(exist_ok=True)
        base_src = (
            "class DenyMeta(type):\n"
            "    def __getattribute__(cls, name):\n"
            "        if name == '__dict__':\n"
            "            raise RuntimeError('denied __dict__')\n"
            "        return super().__getattribute__(name)\n"
            "\n"
            "\n"
            "class Widget(metaclass=DenyMeta):\n"
            "    def value(self):\n"
            "        return 1\n"
        )
        (repo / "app.py").write_text(base_src, encoding="utf-8")
        _git_commit(repo, "base")
        (repo / "app.py").write_text(base_src.replace("        return 1\n", "        return 2\n"), encoding="utf-8")
        (repo / "tests" / "test_meta_widget.py").write_text(
            "import unittest\n"
            "import app\n"
            "\n"
            "\n"
            "class TestMetaWidget(unittest.TestCase):\n"
            "    def test_value(self):\n"
            "        w = app.Widget()\n"
            "        self.assertEqual(w.value(), 2)\n",
            encoding="utf-8",
        )
        _git_commit(repo, "Widget.value returns 2")
        ok, stage = self._gate_verdict(repo, "tests/test_meta_widget.py")
        self.assertIs(ok, True)
        self.assertEqual(stage, "red_then_green_verified")

    def test_base_list_change_blocks_crediting_old_parent_init_attribute(self):
        repo = self._new_repo()
        (repo / "tests").mkdir(exist_ok=True)
        (repo / "app.py").write_text(
            "class Parent:\n"
            "    def __init__(self):\n"
            "        self.base = 1\n"
            "\n"
            "\n"
            "class Other:\n"
            "    pass\n"
            "\n"
            "\n"
            "class Child(Parent):\n"
            "    pass\n",
            encoding="utf-8",
        )
        _git_commit(repo, "base")
        (repo / "app.py").write_text(
            "class Parent:\n"
            "    def __init__(self):\n"
            "        self.base = 1\n"
            "        self.status = 'ok'\n"
            "\n"
            "\n"
            "class Other:\n"
            "    pass\n"
            "\n"
            "\n"
            "class Child(Other):\n"
            "    pass\n",
            encoding="utf-8",
        )
        (repo / "tests" / "test_rebased_child.py").write_text(
            "import unittest\n"
            "import app\n"
            "\n"
            "\n"
            "class TestRebasedChild(unittest.TestCase):\n"
            "    def test_status(self):\n"
            "        if issubclass(app.Child, app.Parent):\n"
            "            self.assertEqual(app.Child().status, 'ok')\n"
            "        else:\n"
            "            self.assertEqual(app.Parent().status, 'ok')\n",
            encoding="utf-8",
        )
        _git_commit(repo, "add Parent.status and rebase Child onto Other")
        self._assert_head_green_base_error(repo, "tests/test_rebased_child.py", "AttributeError")
        ok, stage = self._gate_verdict(repo, "tests/test_rebased_child.py")
        self.assertIs(ok, False)
        self.assertEqual(stage, "base_setup_error_not_assertion")

    def test_explicit_all_rejects_set_literal_and_incompatible_tuple_augassign(self):
        import tempfile
        from pathlib import Path

        from sov_qa.red_green_gate import _changed_api_symbols

        # Part 1: end-to-end gate run where HEAD turns __all__ into a set literal.
        repo = self._new_repo()
        (repo / "tests").mkdir(exist_ok=True)
        (repo / "app.py").write_text("__all__ = ['OLD']\nOLD = 1\n", encoding="utf-8")
        _git_commit(repo, "base")
        (repo / "app.py").write_text(
            "__all__ = {'OLD', 'FEATURE'}\nOLD = 1\nFEATURE = 2\n", encoding="utf-8"
        )
        (repo / "tests" / "test_set_all.py").write_text(
            "import unittest\n"
            "import app\n"
            "\n"
            "if isinstance(app.__all__, list):\n"
            "    from app import *  # noqa: F401,F403\n"
            "\n"
            "\n"
            "class TestSetAll(unittest.TestCase):\n"
            "    def test_feature(self):\n"
            "        if isinstance(app.__all__, list):\n"
            "            self.assertEqual(FEATURE, 2)  # noqa: F405\n"
            "        else:\n"
            "            self.assertEqual(app.FEATURE, 2)\n",
            encoding="utf-8",
        )
        _git_commit(repo, "set-literal __all__ with FEATURE")
        self._assert_head_green_base_error(repo, "tests/test_set_all.py", "NameError")
        ok, stage = self._gate_verdict(repo, "tests/test_set_all.py")
        self.assertIs(ok, False)
        self.assertEqual(stage, "base_setup_error_not_assertion")

        # Part 2: _changed_api_spec must only credit statically valid list/tuple __all__ forms.
        base_src = "__all__ = ['OLD']\nOLD = 1\n"
        cases = [
            ("set_literal", "__all__ = {'OLD', 'FEATURE'}\nOLD = 1\nFEATURE = 2\n", False),
            ("tuple_plus_list", "__all__ = ('OLD',)\n__all__ += ['FEATURE']\nOLD = 1\nFEATURE = 2\n", False),
            ("tuple_plus_tuple", "__all__ = ('OLD',)\n__all__ += ('FEATURE',)\nOLD = 1\nFEATURE = 2\n", True),
            ("list_plus_tuple", "__all__ = ['OLD']\n__all__ += ('FEATURE',)\nOLD = 1\nFEATURE = 2\n", True),
        ]
        for name, head_src, expect_feature in cases:
            with self.subTest(case=name), tempfile.TemporaryDirectory() as base_dir, \
                    tempfile.TemporaryDirectory() as head_dir:
                (Path(base_dir) / "app.py").write_text(base_src, encoding="utf-8")
                (Path(head_dir) / "app.py").write_text(head_src, encoding="utf-8")
                spec = _changed_api_symbols(Path(base_dir), Path(head_dir), ["app.py"])
                exports = spec["wildcard_exports"]["app"]
                if expect_feature:
                    self.assertIn("FEATURE", exports)
                else:
                    self.assertEqual(exports, [])

    def test_metaclass_denying_init_and_new_getattribute_allows_constructor_typeerror_analysis(self):
        meta_src = (
            "class DenyCtorMeta(type):\n"
            "    def __getattribute__(cls, name):\n"
            "        if name in (\"__dict__\", \"__init__\", \"__new__\", "
            "\"__module__\", \"__qualname__\", \"__name__\"):\n"
            "            raise RuntimeError(f\"denied {name}\")\n"
            "        return super().__getattribute__(name)\n"
            "\n"
            "\n"
        )
        repo = self._new_repo()
        (repo / "tests").mkdir(exist_ok=True)
        (repo / "app.py").write_text(
            meta_src
            + "class Widget(metaclass=DenyCtorMeta):\n"
            "    def __init__(self, x=1):\n"
            "        self.x = x\n",
            encoding="utf-8",
        )
        _git_commit(repo, "base")
        (repo / "app.py").write_text(
            meta_src
            + "class Widget(metaclass=DenyCtorMeta):\n"
            "    def __init__(self, x=1, *, flag=False):\n"
            "        self.x = x\n"
            "        self.flag = flag\n",
            encoding="utf-8",
        )
        (repo / "tests" / "test_meta_ctor_kwarg.py").write_text(
            "import unittest\n"
            "import app\n"
            "\n"
            "\n"
            "class TestMetaCtorKwarg(unittest.TestCase):\n"
            "    def test_flag_kwarg(self):\n"
            "        w = app.Widget(1, flag=True)\n"
            "        self.assertEqual(w.x, 1)\n"
            "        self.assertIs(w.flag, True)\n",
            encoding="utf-8",
        )
        _git_commit(repo, "add keyword-only flag to Widget")
        ok, stage = self._gate_verdict(repo, "tests/test_meta_ctor_kwarg.py")
        self.assertIs(ok, True)
        self.assertEqual(stage, "red_then_green_verified")

    def test_caught_failed_star_import_cannot_credit_later_name_error(self):
        repo = self._new_repo()
        (repo / "tests").mkdir(exist_ok=True)
        (repo / "app.py").write_text(
            "__all__ = [\"BROKEN_MISSING\", \"OLD\"]\nOLD = 1\n", encoding="utf-8"
        )
        _git_commit(repo, "base")
        (repo / "app.py").write_text(
            "__all__ = [\"BROKEN_MISSING\", \"OLD\", \"FEATURE\"]\nOLD = 1\nFEATURE = 2\n",
            encoding="utf-8",
        )
        (repo / "tests" / "test_failed_star_import.py").write_text(
            "import unittest\n"
            "import app\n"
            "\n"
            "try:\n"
            "    from app import *  # noqa: F401,F403\n"
            "except AttributeError:\n"
            "    star_failed = True\n"
            "else:\n"
            "    star_failed = False\n"
            "\n"
            "\n"
            "class TestFailedStar(unittest.TestCase):\n"
            "    def test_feature(self):\n"
            "        if not hasattr(app, \"FEATURE\"):\n"
            "            self.assertEqual(FEATURE, 2)  # noqa: F405\n"
            "        else:\n"
            "            self.assertTrue(star_failed)\n"
            "            self.assertEqual(app.FEATURE, 2)\n",
            encoding="utf-8",
        )
        _git_commit(repo, "add FEATURE behind broken __all__ entry")
        self._assert_head_green_base_error(repo, "tests/test_failed_star_import.py", "NameError")
        ok, stage = self._gate_verdict(repo, "tests/test_failed_star_import.py")
        self.assertIs(ok, False)
        self.assertEqual(stage, "base_setup_error_not_assertion")

    def test_conditional_init_attribute_not_credited_as_missing_api(self):
        base_app = (
            "class Widget:\n"
            "    def __init__(self, enabled=False):\n"
            "        self.enabled = enabled\n"
        )
        heads = {
            "if_branch": base_app + "        if enabled:\n" + "            self.status = \"ok\"\n",
            "early_return": base_app + "        if not enabled:\n" + "            return\n" + "        self.status = \"ok\"\n",
        }
        test_src = (
            "import unittest\n"
            "import app\n"
            "\n"
            "\n"
            "class TestCondInit(unittest.TestCase):\n"
            "    def test_status(self):\n"
            "        if not hasattr(app.Widget(enabled=True), \"status\"):\n"
            "            self.assertEqual(app.Widget().status, \"ok\")\n"
            "        else:\n"
            "            self.assertEqual(app.Widget(enabled=True).status, \"ok\")\n"
        )
        for label, head_app in heads.items():
            with self.subTest(label):
                repo = self._new_repo()
                (repo / "app.py").write_text(base_app, encoding="utf-8")
                _git_commit(repo, "base widget without status")
                (repo / "app.py").write_text(head_app, encoding="utf-8")
                (repo / "tests" / "test_cond_init_attr.py").write_text(test_src, encoding="utf-8")
                _git_commit(repo, "add conditional status " + label)
                self._assert_head_green_base_error(repo, "tests/test_cond_init_attr.py", "AttributeError")
                self.assertEqual(self._gate_verdict(repo, "tests/test_cond_init_attr.py"), (False, "base_setup_error_not_assertion"))

    def test_chained_method_call_on_metaclass_denying_dict_instance_is_accepted(self):
        meta_src = (
            "class DenyMeta(type):\n"
            "    def __getattribute__(cls, name):\n"
            "        if name == \"__dict__\":\n"
            "            raise AttributeError(name)\n"
            "        return super().__getattribute__(name)\n"
            "\n"
            "\n"
        )
        base_client = "class Client:\n    def save(self):\n        return 1\n\n\n"
        head_client = "class Client:\n    def save(self, *, flag=False):\n        return 2 if flag else 1\n\n\n"
        holders = {
            "dict_instance": "class Holder(metaclass=DenyMeta):\n    def __init__(self):\n        self.client = Client()\n",
            "slotted_instance": "class Holder(metaclass=DenyMeta):\n    __slots__ = (\"client\",)\n\n    def __init__(self):\n        self.client = Client()\n",
        }
        test_src = (
            "import unittest\n"
            "import app\n"
            "\n"
            "\n"
            "class TestMetaChained(unittest.TestCase):\n"
            "    def test_save_flag(self):\n"
            "        holder = app.Holder()\n"
            "        self.assertEqual(holder.client.save(flag=True), 2)\n"
        )
        for label, holder_src in holders.items():
            with self.subTest(label):
                repo = self._new_repo()
                (repo / "app.py").write_text(meta_src + base_client + holder_src, encoding="utf-8")
                _git_commit(repo, "base client without flag")
                (repo / "app.py").write_text(meta_src + head_client + holder_src, encoding="utf-8")
                (repo / "tests" / "test_meta_chained.py").write_text(test_src, encoding="utf-8")
                _git_commit(repo, "add save flag " + label)
                self.assertEqual(self._gate_verdict(repo, "tests/test_meta_chained.py"), (True, "red_then_green_verified"))

    def test_head_broken_all_entry_rejects_successful_base_star_import(self):
        head_variants = {
            "never_bound": '__all__ = ["MISSING", "FEATURE"]\nFEATURE = 2\n',
            "conditionally_deleted": (
                'MISSING = 1\nFEATURE = 2\nif FEATURE:\n    del MISSING\n'
                '__all__ = ["MISSING", "FEATURE"]\n'
            ),
            # Python clears `OLD` on exiting `except ... as OLD:`, so `from app import *`
            # raises AttributeError on HEAD before binding FEATURE.
            "except_as_cleared": (
                'OLD = 1\nFEATURE = 2\ntry:\n    raise ValueError("x")\n'
                'except ValueError as OLD:\n    pass\n'
                '__all__ = ["OLD", "FEATURE"]\n'
            ),
            "del_via_sys_modules": (
                'import sys\nMISSING = 1\nFEATURE = 2\n'
                'del sys.modules[__name__].MISSING\n'
                '__all__ = ["MISSING", "FEATURE"]\n'
            ),
            "del_via_helper_global": (
                'MISSING = 1\nFEATURE = 2\ndef _drop():\n    global MISSING\n    del MISSING\n_drop()\n'
                '__all__ = ["MISSING", "FEATURE"]\n'
            ),
        }
        test_src = (
            "import unittest\n"
            "import app\n"
            "\n"
            "try:\n"
            "    from app import *  # noqa: F401,F403\n"
            "except AttributeError:\n"
            "    head_star_failed = True\n"
            "else:\n"
            "    head_star_failed = False\n"
            "\n"
            "\n"
            "class TestHeadBrokenStar(unittest.TestCase):\n"
            "    def test_feature(self):\n"
            '        if not hasattr(app, "FEATURE"):\n'
            "            self.assertEqual(FEATURE, 2)  # noqa: F405\n"
            "        else:\n"
            "            self.assertTrue(head_star_failed)\n"
            "            self.assertEqual(app.FEATURE, 2)\n"
        )
        for variant, head_app_src in head_variants.items():
            with self.subTest(variant=variant):
                repo = self._new_repo()
                (repo / "app.py").write_text('__all__ = ["OLD"]\nOLD = 1\n', encoding="utf-8")
                _git_commit(repo, "base star ok")
                (repo / "app.py").write_text(head_app_src, encoding="utf-8")
                (repo / "tests").mkdir(exist_ok=True)
                (repo / "tests" / "test_head_broken_star.py").write_text(test_src, encoding="utf-8")
                _git_commit(repo, f"head broken __all__ ({variant})")
                self._assert_head_green_base_error(repo, "tests/test_head_broken_star.py", "NameError")
                self.assertEqual(
                    self._gate_verdict(repo, "tests/test_head_broken_star.py"),
                    (False, "base_setup_error_not_assertion"),
                )

    def test_deleted_init_attribute_not_credited_as_missing_api(self):
        cases = {
            "del_stmt": 'self.status = "ok"\n        del self.status',
            "delattr_call": 'self.status = "ok"\n        delattr(self, "status")',
            "del_dunder_dict": 'self.status = "ok"\n        del self.__dict__',
            "delattr_dunder_dict": 'self.status = "ok"\n        delattr(self, "__dict__")',
            "object_delattr": 'self.status = "ok"\n        object.__delattr__(self, "status")',
            "self_delattr": 'self.status = "ok"\n        self.__delattr__("status")',
            "helper_method_del": (
                'self.status = "ok"\n        self._clear()\n\n'
                '    def _clear(self):\n        del self.status'
            ),
        }
        test_src = (
            "import unittest\n"
            "import app\n"
            "\n"
            "\n"
            "class TestDelInitAttr(unittest.TestCase):\n"
            "    def test_status(self):\n"
            '        if not getattr(app, "READY", False):\n'
            '            self.assertEqual(app.Widget().status, "ok")\n'
            "        else:\n"
            '            self.assertFalse(hasattr(app.Widget(), "status"))\n'
        )
        for label, body in cases.items():
            with self.subTest(label=label):
                repo = self._new_repo()
                (repo / "app.py").write_text(
                    "class Widget:\n    def __init__(self):\n        self.base = 1\n",
                    encoding="utf-8",
                )
                _git_commit(repo, "base widget " + label)
                (repo / "app.py").write_text(
                    "READY = True\n\n\n"
                    "class Widget:\n"
                    "    def __init__(self):\n"
                    "        self.base = 1\n"
                    "        " + body + "\n",
                    encoding="utf-8",
                )
                (repo / "tests").mkdir(exist_ok=True)
                (repo / "tests" / "test_del_init_attr.py").write_text(test_src, encoding="utf-8")
                _git_commit(repo, "head deleted attr " + label)
                self._assert_head_green_base_error(repo, "tests/test_del_init_attr.py", "AttributeError")
                self.assertEqual(
                    self._gate_verdict(repo, "tests/test_del_init_attr.py"),
                    (False, "base_setup_error_not_assertion"),
                )

    def test_chained_method_call_on_holder_with_raising_dict_property_is_accepted(self):
        repo = self._new_repo()
        base_src = (
            "class Client:\n"
            "    def save(self):\n"
            "        return 1\n"
            "\n"
            "\n"
            "def _deny_dict(self):\n"
            '    raise RuntimeError("denied __dict__ property")\n'
            "\n"
            "\n"
            "class Holder:\n"
            "    def __init__(self):\n"
            "        self.client = Client()\n"
            "\n"
            "    __dict__ = property(_deny_dict)\n"
        )
        head_src = base_src.replace(
            "    def save(self):\n        return 1\n",
            "    def save(self, *, flag=False):\n        return 2 if flag else 1\n",
        )
        self.assertNotEqual(base_src, head_src)
        (repo / "app.py").write_text(base_src, encoding="utf-8")
        _git_commit(repo, "base holder dict property")
        (repo / "app.py").write_text(head_src, encoding="utf-8")
        test_src = (
            "import unittest\n"
            "import app\n"
            "\n"
            "\n"
            "class TestDictPropChained(unittest.TestCase):\n"
            "    def test_save_flag(self):\n"
            "        holder = app.Holder()\n"
            "        self.assertEqual(holder.client.save(flag=True), 2)\n"
        )
        (repo / "tests").mkdir(exist_ok=True)
        (repo / "tests" / "test_dict_prop_chained.py").write_text(test_src, encoding="utf-8")
        _git_commit(repo, "add save flag dict property holder")
        self.assertEqual(
            self._gate_verdict(repo, "tests/test_dict_prop_chained.py"),
            (True, "red_then_green_verified"),
        )

    def _round3_base_repo(self, base_app):
        import subprocess
        import tempfile
        from pathlib import Path

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        repo = Path(tmp.name)
        subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
        subprocess.run(["git", "config", "user.email", "round3@example.com"], cwd=repo, check=True)
        subprocess.run(["git", "config", "user.name", "round3"], cwd=repo, check=True)
        subprocess.run(["git", "config", "commit.gpgsign", "false"], cwd=repo, check=True)
        (repo / "app.py").write_text(base_app, encoding="utf-8")
        _git_commit(repo, "base app")
        return repo

    def _round3_head_commit(self, repo, head_app, test_rel, test_src):
        (repo / "app.py").write_text(head_app, encoding="utf-8")
        (repo / "tests").mkdir(exist_ok=True)
        (repo / test_rel).write_text(test_src, encoding="utf-8")
        _git_commit(repo, "head app and test")

    def test_conditional_implicit_export_and_failed_base_star_with_valid_head_rejected(self):
        with self.subTest("conditional_implicit_export"):
            repo = self._round3_base_repo("OLD = 1\n")
            test_rel = "tests/test_cond_implicit_export.py"
            test_src = (
                "import unittest\n\n"
                "import app\n"
                "from app import *  # noqa: F401,F403\n\n\n"
                "class TestFeature(unittest.TestCase):\n"
                "    def test_feature(self):\n"
                "        if not getattr(app, \"READY\", False):\n"
                "            FEATURE  # noqa: F405\n"
                "        else:\n"
                "            self.assertTrue(app.READY)\n"
            )
            self._round3_head_commit(
                repo,
                "OLD = 1\nREADY = True\nif False:\n    FEATURE = 1\n",
                test_rel,
                test_src,
            )
            self._assert_head_green_base_error(repo, test_rel, "NameError")
            self.assertEqual(
                self._gate_verdict(repo, test_rel),
                (False, "base_setup_error_not_assertion"),
            )

        with self.subTest("failed_base_star_valid_head_exports"):
            repo = self._round3_base_repo('__all__ = ["BROKEN_BASE"]\nOLD = 1\n')
            test_rel = "tests/test_failed_base_star.py"
            test_src = (
                "import unittest\n\n"
                "import app\n\n"
                "try:\n"
                "    from app import *  # noqa: F401,F403\n"
                "except AttributeError:\n"
                "    pass\n\n\n"
                "class TestFeature(unittest.TestCase):\n"
                "    def test_feature(self):\n"
                "        if not hasattr(app, \"FEATURE\"):\n"
                "            FEATURE  # noqa: F405\n"
                "        else:\n"
                "            self.assertEqual(app.FEATURE, 2)\n"
            )
            self._round3_head_commit(
                repo,
                '__all__ = ["OLD", "FEATURE"]\nOLD = 1\nFEATURE = 2\n',
                test_rel,
                test_src,
            )
            self._assert_head_green_base_error(repo, test_rel, "NameError")
            self.assertEqual(
                self._gate_verdict(repo, test_rel),
                (False, "base_setup_error_not_assertion"),
            )

    def test_head_new_skipping_init_blocks_instance_member_credit(self):
        repo = self._round3_base_repo(
            "class Widget:\n    def __init__(self):\n        self.base = 1\n"
        )
        test_rel = "tests/test_new_skips_init_attr.py"
        test_src = (
            "import unittest\n\n"
            "import app\n\n\n"
            "class TestWidget(unittest.TestCase):\n"
            "    def test_status(self):\n"
            "        if not getattr(app, \"READY\", False):\n"
            "            app.Widget().status\n"
            "        else:\n"
            "            self.assertEqual(app.Widget(), {})\n"
        )
        self._round3_head_commit(
            repo,
            (
                "READY = True\n\n\n"
                "class Widget:\n"
                "    def __new__(cls):\n"
                "        return {}\n\n"
                "    def __init__(self):\n"
                "        self.base = 1\n"
                "        self.status = \"ok\"\n"
            ),
            test_rel,
            test_src,
        )
        self._assert_head_green_base_error(repo, test_rel, "AttributeError")
        self.assertEqual(
            self._gate_verdict(repo, test_rel),
            (False, "base_setup_error_not_assertion"),
        )

    def test_chained_method_call_on_holder_with_raising_dict_subclass_is_accepted(self):
        bad_dict_and_holder = (
            "class BadDict(dict):\n"
            "    def __contains__(self, key):\n"
            "        raise RuntimeError(\"boom dict\")\n\n"
            "    def __getitem__(self, key):\n"
            "        raise RuntimeError(\"boom dict\")\n\n\n"
        )
        holder_src = (
            "\n\nclass Holder:\n"
            "    def __init__(self):\n"
            "        d = BadDict()\n"
            "        dict.__setitem__(d, \"client\", Client())\n"
            "        object.__setattr__(self, \"__dict__\", d)\n"
        )
        base_app = (
            bad_dict_and_holder
            + "class Client:\n    def save(self):\n        return 1\n"
            + holder_src
        )
        head_app = (
            bad_dict_and_holder
            + "class Client:\n    def save(self, *, flag=False):\n        return 2 if flag else 1\n"
            + holder_src
        )
        repo = self._round3_base_repo(base_app)
        test_rel = "tests/test_bad_dict_chained.py"
        test_src = (
            "import unittest\n\n"
            "import app\n\n\n"
            "class TestBadDictChained(unittest.TestCase):\n"
            "    def test_save_flag(self):\n"
            "        holder = app.Holder()\n"
            "        self.assertEqual(holder.client.save(flag=True), 2)\n"
        )
        self._round3_head_commit(repo, head_app, test_rel, test_src)
        self.assertEqual(
            self._gate_verdict(repo, test_rel),
            (True, "red_then_green_verified"),
        )

    def test_removed_child_new_exposing_parent_new_skipping_init_blocks_instance_credit(self):
        repo = self._new_repo()
        base_app = (
            "class Parent:\n"
            "    def __new__(cls):\n"
            "        return {}\n"
            "\n"
            "\n"
            "class Child(Parent):\n"
            "    def __new__(cls):\n"
            "        return object.__new__(cls)\n"
            "\n"
            "    def __init__(self):\n"
            "        self.base = 1\n"
        )
        (repo / "app.py").write_text(base_app, encoding="utf-8")
        _git_commit(repo, "base")
        head_app = (
            "READY = True\n"
            "\n"
            "\n"
            "class Parent:\n"
            "    def __new__(cls):\n"
            "        return {}\n"
            "\n"
            "\n"
            "class Child(Parent):\n"
            "    def __init__(self):\n"
            "        self.base = 1\n"
            "        self.status = \"ok\"\n"
        )
        test_rel = "tests/test_removed_child_new.py"
        test_src = (
            "import unittest\n"
            "import app\n"
            "\n"
            "\n"
            "class TestRemovedChildNew(unittest.TestCase):\n"
            "    def test_status(self):\n"
            "        if not getattr(app, \"READY\", False):\n"
            "            self.assertEqual(app.Child().status, \"ok\")\n"
            "        else:\n"
            "            self.assertEqual(app.Child(), {})\n"
        )
        (repo / "app.py").write_text(head_app, encoding="utf-8")
        (repo / "tests").mkdir(exist_ok=True)
        (repo / test_rel).write_text(test_src, encoding="utf-8")
        _git_commit(repo, "head")
        self._assert_head_green_base_error(repo, test_rel, "AttributeError")
        self.assertEqual(
            self._gate_verdict(repo, test_rel),
            (False, "base_setup_error_not_assertion"),
        )

    def test_deleted_module_binding_blocks_explicit_from_import_credit(self):
        head_app = "OLD = 1\nREADY = True\nFEATURE = 1\ndel FEATURE\n"
        cases = (
            (
                "from_import",
                "            from app import FEATURE\n"
                "            self.assertEqual(FEATURE, 1)\n",
                "ImportError",
            ),
            (
                "module_attr",
                "            self.assertEqual(app.FEATURE, 1)\n",
                "AttributeError",
            ),
        )
        for case_name, base_branch, expected_error in cases:
            with self.subTest(case=case_name):
                repo = self._new_repo()
                (repo / "app.py").write_text("OLD = 1\n", encoding="utf-8")
                _git_commit(repo, "base")
                test_rel = f"tests/test_deleted_explicit_{case_name}.py"
                test_src = (
                    "import unittest\n"
                    "import app\n"
                    "\n"
                    "\n"
                    "class TestDeletedExplicitImport(unittest.TestCase):\n"
                    "    def test_feature(self):\n"
                    "        if not getattr(app, \"READY\", False):\n"
                    + base_branch
                    + "        else:\n"
                    "            self.assertTrue(app.READY)\n"
                )
                (repo / "app.py").write_text(head_app, encoding="utf-8")
                (repo / "tests").mkdir(exist_ok=True)
                (repo / test_rel).write_text(test_src, encoding="utf-8")
                _git_commit(repo, "head")
                self._assert_head_green_base_error(repo, test_rel, expected_error)
                self.assertEqual(
                    self._gate_verdict(repo, test_rel),
                    (False, "base_setup_error_not_assertion"),
                )

    def test_aliased_module_dict_deletion_blocks_star_import_credit(self):
        test_rel = "tests/test_aliased_dict_del.py"
        test_src = (
            "import unittest\n"
            "import other\n"
            "from app import *  # noqa: F401,F403\n"
            "\n"
            "\n"
            "class TestAliasedDictDel(unittest.TestCase):\n"
            "    def test_feature(self):\n"
            "        if not getattr(other, \"READY\", False):\n"
            "            self.assertEqual(FEATURE, 1)  # noqa: F405\n"
            "        else:\n"
            "            self.assertTrue(other.READY)\n"
        )
        variants = (
            ("globals_alias_pop", "OLD = 1\nFEATURE = 1\ng = globals()\ng.pop('FEATURE')\n"),
            ("globals_delitem", "OLD = 1\nFEATURE = 1\nglobals().__delitem__('FEATURE')\n"),
            (
                "sys_modules_dict_pop",
                "import sys\nOLD = 1\nFEATURE = 1\nsys.modules[__name__].__dict__.pop('FEATURE')\n",
            ),
            (
                "sys_modules_dict_alias_pop",
                "import sys\nOLD = 1\nFEATURE = 1\nd = sys.modules[__name__].__dict__\nd.pop('FEATURE')\n",
            ),
        )
        for label, head_app in variants:
            with self.subTest(label):
                repo = self._new_repo()
                (repo / "app.py").write_text("OLD = 1\n", encoding="utf-8")
                (repo / "other.py").write_text("OTHER = 0\n", encoding="utf-8")
                _git_commit(repo, "base")
                (repo / "app.py").write_text(head_app, encoding="utf-8")
                (repo / "other.py").write_text("OTHER = 0\nREADY = True\n", encoding="utf-8")
                (repo / "tests").mkdir(exist_ok=True)
                (repo / test_rel).write_text(test_src, encoding="utf-8")
                _git_commit(repo, "head")
                self._assert_head_green_base_error(repo, test_rel, "NameError")
                self.assertEqual(
                    self._gate_verdict(repo, test_rel),
                    (False, "base_setup_error_not_assertion"),
                )

    def test_deleted_class_body_attribute_not_credited_as_missing_api(self):
        base_app = "class Widget:\n    base = 1\n"
        test_rel = "tests/test_deleted_class_attr.py"
        test_src = (
            "import unittest\n"
            "\n"
            "import app\n"
            "\n"
            "\n"
            "class TestDeletedClassAttr(unittest.TestCase):\n"
            "    def test_status(self):\n"
            "        if not getattr(app, \"READY\", False):\n"
            "            self.assertEqual(app.Widget().status, \"ok\")\n"
            "        else:\n"
            "            self.assertFalse(hasattr(app.Widget(), \"status\"))\n"
            "\n"
            "\n"
            "if __name__ == \"__main__\":\n"
            "    unittest.main()\n"
        )
        head_variants = {
            "del_class_attr": (
                "READY = True\n\n\n"
                "class Widget:\n"
                "    base = 1\n"
                "    status = \"ok\"\n"
                "    del status\n"
            ),
            "conditional_class_attr": (
                "READY = True\n\n\n"
                "class Widget:\n"
                "    base = 1\n"
                "    if False:\n"
                "        status = \"ok\"\n"
            ),
        }
        for label, head_app in head_variants.items():
            with self.subTest(label):
                repo = self._new_repo()
                (repo / "app.py").write_text(base_app, encoding="utf-8")
                _git_commit(repo, "base")
                (repo / "app.py").write_text(head_app, encoding="utf-8")
                (repo / "tests").mkdir(exist_ok=True)
                (repo / test_rel).write_text(test_src, encoding="utf-8")
                _git_commit(repo, "head")
                self._assert_head_green_base_error(repo, test_rel, "AttributeError")
                self.assertEqual(
                    self._gate_verdict(repo, test_rel),
                    (False, "base_setup_error_not_assertion"),
                )

    def test_descriptor_init_call_site_control_reaches_ctor_branch(self):
        test_rel = 'tests/test_widget_ctor.py'
        base_app = '\n'.join([
            'class Widget:',
            '    def __new__(cls):',
            '        return object.__new__(cls)',
            '',
            '    def __init__(self):',
            '        pass',
            '',
        ])
        head_app = '\n'.join([
            'class Widget:',
            '    def __new__(cls, *args, **kwargs):',
            '        return object.__new__(cls)',
            '',
            '    def __init__(self, mode=None):',
            '        self.mode = mode',
            '',
        ])
        test_src = '\n'.join([
            'import unittest',
            'import app',
            '',
            '',
            'class TestWidget(unittest.TestCase):',
            '    def test_mode(self):',
            "        widget = app.Widget(mode='fast')",
            "        self.assertEqual(widget.mode, 'fast')",
            '',
        ])
        repo = self._new_repo()
        (repo / 'app.py').write_text(base_app, encoding='utf-8')
        _git_commit(repo, 'base')
        (repo / 'app.py').write_text(head_app, encoding='utf-8')
        (repo / 'tests').mkdir(exist_ok=True)
        (repo / test_rel).write_text(test_src, encoding='utf-8')
        _git_commit(repo, 'head')
        self._assert_head_green_base_error(repo, test_rel, 'TypeError')
        ok_control, reason_control = self._gate_verdict(repo, test_rel)
        self.assertIs(ok_control, True, reason_control)

    def test_class_body_global_assignment_not_credited_as_class_member(self):
        from sov_qa.red_green_gate import _changed_api_symbols

        def _members(result, owner):
            owner_members = result['owner_members'] if isinstance(result, dict) else getattr(result, 'owner_members')
            return set(owner_members.get(owner, ()) or ())

        def _symbols(base_src, head_src):
            td = tempfile.TemporaryDirectory()
            self.addCleanup(td.cleanup)
            root = Path(td.name)
            base_dir = root / 'base'
            head_dir = root / 'head'
            base_dir.mkdir()
            head_dir.mkdir()
            (base_dir / 'app.py').write_text(base_src, encoding='utf-8')
            (head_dir / 'app.py').write_text(head_src, encoding='utf-8')
            return _changed_api_symbols(base_dir, head_dir, ['app.py'])

        base_app = 'class Widget:\n    pass\n'
        member_head = 'class Widget:\n    status = \'ok\'\n'
        global_head = 'status = None\n\n\nclass Widget:\n    global status\n    status = \'ok\'\n'
        self.assertIn('status', _members(_symbols(base_app, member_head), 'app.py|Widget'))
        self.assertNotIn('status', _members(_symbols(base_app, global_head), 'app.py|Widget'))
        test_rel = 'tests/test_widget_status.py'
        test_src = '\n'.join([
            'import unittest',
            'import app',
            '',
            '',
            'class TestWidget(unittest.TestCase):',
            '    def test_status(self):',
            "        if getattr(app, 'status', None) == 'ok':",
            "            self.assertEqual(app.status, 'ok')",
            '        else:',
            "            self.assertEqual(app.Widget().status, 'ok')",
            '',
        ])
        repo = self._new_repo()
        (repo / 'app.py').write_text(base_app, encoding='utf-8')
        _git_commit(repo, 'base')
        (repo / 'app.py').write_text(global_head, encoding='utf-8')
        (repo / 'tests').mkdir(exist_ok=True)
        (repo / test_rel).write_text(test_src, encoding='utf-8')
        _git_commit(repo, 'head')
        self._assert_head_green_base_error(repo, test_rel, 'AttributeError')
        ok, reason = self._gate_verdict(repo, test_rel)
        self.assertIs(ok, False, reason)

    def test_nested_class_conditional_or_deleted_does_not_crash_gate(self):
        test_rel = 'tests/test_ready.py'
        variants = {
            'conditional_inner': 'class Outer:\n    if False:\n        class Inner:\n            pass\n',
            'deleted_inner': 'class Outer:\n    class Inner:\n        pass\n\n\ndel Outer.Inner\n',
            'setattr_outer': 'class Outer:\n    class Inner:\n        pass\n\n\nsetattr(Outer, \'x\', 1)\n',
        }
        test_src = 'import unittest\nimport app\n\n\nclass TestReady(unittest.TestCase):\n    def test_ready(self):\n        self.assertEqual(app.READY, 2)\n'
        for label, outer_src in variants.items():
            with self.subTest(label):
                repo = self._new_repo()
                (repo / 'app.py').write_text('READY = 1\n\n\n' + outer_src, encoding='utf-8')
                _git_commit(repo, 'base')
                (repo / 'app.py').write_text('READY = 2\n\n\n' + outer_src, encoding='utf-8')
                (repo / 'tests').mkdir(exist_ok=True)
                (repo / test_rel).write_text(test_src, encoding='utf-8')
                _git_commit(repo, 'head')
                ok, reason = self._gate_verdict(repo, test_rel)
                self.assertIs(ok, True, reason)


class TestTestGateBaseline(unittest.TestCase):
    def test_removed_baseline_cannot_mask_newly_broken_handler(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        repo = Path(td.name)
        _git(repo, "init")
        (repo / "tests").mkdir()
        (repo / "tests" / "__init__.py").write_text("", encoding="utf-8")
        base_src = "import unittest\n\n\nclass TestSample(unittest.TestCase):\n    def test_a(self):\n        try:\n            int(\"x\")\n        except ValueError:\n            pass\n\n    def test_b(self):\n        try:\n            int(\"x\")\n        except ValueError as exc:\n            self.assertIsNotNone(exc)\n        items = [1, 2]\n        self.assertEqual(len(items), 2)\n"
        target = repo / "tests" / "test_sample.py"
        target.write_text(base_src, encoding="utf-8")
        _git_commit(repo, "base")
        fixed_src = "import unittest\n\n\nclass TestSample(unittest.TestCase):\n    def test_a(self):\n        with self.assertRaises(ValueError):\n            int(\"x\")\n\n    def test_b(self):\n        try:\n            int(\"x\")\n        except ValueError as exc:\n            pass\n        items = [1, 2]\n        self.assertEqual(len(items), 2)\n"
        target.write_text(fixed_src, encoding="utf-8")
        result = scan_tests(repo / "tests/test_sample.py", base_ref="HEAD", repo=repo)
        ok = _field(result, "ok") if not isinstance(result, (tuple, list)) else result[0]
        self.assertIs(ok, False)
        findings = _findings(result)
        self.assertTrue(any(_finding_kind(f) == "swallowed_exception" for f in findings), findings)

    def test_removed_baseline_cannot_mask_out_of_span_new_finding(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        repo = Path(td.name)
        _git(repo, "init")
        (repo / "tests").mkdir()
        (repo / "tests" / "__init__.py").write_text("", encoding="utf-8")
        base_lines = ["import unittest", "", "", "class TestSample(unittest.TestCase):", "    def test_a(self):", "        value = 1", "", "    def test_b(self):", "        items = [1, 2]", "        self.assertEqual(len(items), 2)", ""]
        base_src = "\n".join(base_lines)
        target = repo / "tests" / "test_sample.py"
        target.write_text(base_src, encoding="utf-8")
        _git_commit(repo, "base")
        fixed_lines = ["import unittest", "", "", "class TestSample(unittest.TestCase):", "    def test_a(self):", "        value = 1", "        self.assertEqual(value, 1)", "", "    def test_b(self):", "        items = [1, 2]", ""]
        fixed_src = "\n".join(fixed_lines)
        target.write_text(fixed_src, encoding="utf-8")
        result = scan_tests(repo / "tests/test_sample.py", base_ref="HEAD", repo=repo)
        ok = _field(result, "ok") if not isinstance(result, (tuple, list)) else result[0]
        self.assertIs(ok, False)
        findings = _findings(result)
        expected_line = fixed_lines.index("    def test_b(self):") + 1
        matching = [f for f in findings if _finding_kind(f) == "zero_assertions" and (_field(f, "line") or _field(f, "lineno") or _field(f, "line_number")) == expected_line]
        self.assertTrue(matching, findings)

    def test_deleting_adjacent_line_after_single_line_baseline_stays_non_blocking(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        repo = Path(td.name)
        _git(repo, "init")
        (repo / "tests").mkdir()
        (repo / "tests" / "__init__.py").write_text("", encoding="utf-8")
        base_lines = ["import unittest", "", "", "class TestSample(unittest.TestCase):", "    def test_a(self):", "        self.assertEqual(1, 1)", "        # adjacent comment to be deleted", "        x = 2", "        self.assertEqual(x, 2)", ""]
        target = repo / "tests" / "test_sample.py"
        target.write_text("\n".join(base_lines), encoding="utf-8")
        _git_commit(repo, "base")
        head_lines = ["import unittest", "", "", "class TestSample(unittest.TestCase):", "    def test_a(self):", "        self.assertEqual(1, 1)", "        x = 2", "        self.assertEqual(x, 2)", ""]
        target.write_text("\n".join(head_lines), encoding="utf-8")
        result = scan_tests(repo / "tests/test_sample.py", base_ref="HEAD", repo=repo)
        ok = _field(result, "ok") if not isinstance(result, (tuple, list)) else result[0]
        self.assertIs(ok, True)
        findings = _findings(result)
        self.assertEqual(findings, [])
        self.assertGreaterEqual(result["baseline_count"] if isinstance(result, dict) else _field(result, "baseline_count"), 1)

    def test_gitattributes_minus_diff_still_blocks_edited_violation(self):
        def _make_repo(head_line):
            td = tempfile.TemporaryDirectory()
            self.addCleanup(td.cleanup)
            repo = Path(td.name)
            _git(repo, "init")
            (repo / ".gitattributes").write_text("tests/*.py -diff\n", encoding="utf-8")
            (repo / "tests").mkdir()
            (repo / "tests" / "__init__.py").write_text("", encoding="utf-8")
            lines = ["import unittest", "", "class TestAttr(unittest.TestCase):", "    def test_a(self):", "        self.assertTrue(True)", ""]
            target = repo / "tests" / "test_attr.py"
            target.write_text("\n".join(lines), encoding="utf-8")
            _git_commit(repo, "base")
            if head_line is None:
                (repo / "notes.txt").write_text("unrelated\n", encoding="utf-8")
            else:
                lines[4] = head_line
                target.write_text("\n".join(lines), encoding="utf-8")
            _git_commit(repo, "head")
            return repo

        def _ok(result):
            return _field(result, "ok") if not isinstance(result, (tuple, list)) else result[0]

        edited = _make_repo("        self.assertTrue(True)  # edited in place")
        diff = subprocess.run(["git", "diff", "HEAD~1", "HEAD", "--", "tests/test_attr.py"], cwd=str(edited), capture_output=True, text=True, timeout=60)
        self.assertEqual(diff.returncode, 0, diff.stderr)
        self.assertIn("Binary files", diff.stdout)
        self.assertNotIn("@@", diff.stdout)
        res = scan_tests(edited / "tests/test_attr.py", base_ref="HEAD~1", repo=edited)
        self.assertIs(_ok(res), False)
        control_repo = _make_repo(None)
        control = scan_tests(control_repo / "tests/test_attr.py", base_ref="HEAD~1", repo=control_repo)
        self.assertIs(_ok(control), True)


if __name__ == "__main__":
    unittest.main()
