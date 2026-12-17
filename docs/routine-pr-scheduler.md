# Bounded Routine PR Scheduler & Merge Delegation Runbook

Operator guide for the QA-only assigned-PR scheduler installed on `sov-factory`.

## 1. Architecture & Separation of Duties

The automation separates review verification from merge execution using existing credentials only (no secret sharing, no new GitHub/Agile grants, no public webhooks, no broad repository scans):

1. **Review-only scheduler (`sovworks-qa-routine.timer` -> `sovworks-qa-routine.service`)**
   - Runs every 5 minutes (`OnBootSec=2min`, `OnActiveSec=1min`, `OnUnitActiveSec=5min`, `RandomizedDelaySec=15s`) as `User=sovworks-review`, `Group=sovworks-review`, `TimeoutStartSec=1080`, `NoNewPrivileges=yes`, `PrivateTmp=yes`.
   - Wrapper `/usr/local/sbin/sov-qa-routine-tick` enforces:
     - Self non-overlap via `flock -n` on `/var/lib/sovworks/qa/routine_prs/tick.lock`.
     - Strict non-overlap with `sovworks-loop@codex.service` (yields cleanly with `skipped` whenever the sprint loop is active).
     - Hard per-tick cap `MAX_TARGETS=1` (`--max-targets 1`).
     - Existing `sovworks-review` tokens only (`/etc/sovworks/github_token_review`, `/etc/sovworks/agent_token_review`, `/etc/sovworks/agile_token_review`; **no merge token**).
   - Evaluates ONLY explicitly enabled PRs in `/etc/sovworks/routine_prs/assignments.json` (empty list -> zero-call `noop`).
   - Once required CI checks, eligibility checks, protected-path exact-head human approval (if any), and independent `sov-qa/review` are all green, emits one durable, deduped (`repo#pr:head_sha`) `qa-routine-merge-ready` Agile handoff to `neon`.
2. **Authorized merge-operator consumer (`neon`, `--consume-merge-ready`)**
   - Treats the `qa-routine-merge-ready` handoff strictly as an **untrusted wakeup only**.
   - Fetches authoritative open handoffs directly from `sov-agile`, verifies `sender_id == "sovworks-review"`, `recipient == "neon"`, `ref_id == "qa-routine-merge-ready"`, and `status == "open"`.
   - Re-verifies active explicit assignment in `/etc/sovworks/routine_prs/assignments.json`, enrolled repo allowlist, exact `head_sha`, `base_ref`, holds, protected-path exact-head human approval, fresh required CI checks, and fresh independent `sov-qa/review` anew against GitHub (with review launching disabled) before executing exact-head squash merge via `/etc/sovworks/github_token_merge`.
   - Persists terminal outcomes (`merged`, `already_merged`, `rejected`) in `_merge_consumer_state.json` and replies to close the handoff; transient holds leave the handoff open for recovery.

## 2. Managing Explicit PR Assignments (Audited CLI)

`/etc/sovworks/routine_prs/assignments.json` is `root:root` (`0644`); `sovworks-review` cannot modify it. Use `/usr/local/sbin/sov-qa-assign-pr` (writes atomically after schema validation, appends JSONL records to `/etc/sovworks/routine_prs/assignments_audit.jsonl`, and logs to syslog):

```bash
# List current assignments
/usr/local/sbin/sov-qa-assign-pr list

# Assign one explicit routine PR
sudo /usr/local/sbin/sov-qa-assign-pr add \
  --repo sovereignworks/sov-qa --pr 123 \
  --required-ci gate-guard --required-ci test \
  --author-family google --reason "routine doc update"

# Disable or remove an assignment
sudo /usr/local/sbin/sov-qa-assign-pr disable --repo sovereignworks/sov-qa --pr 123 --reason "pause"
sudo /usr/local/sbin/sov-qa-assign-pr remove --repo sovereignworks/sov-qa --pr 123 --reason "merged"
```

## 3. Failure Alerting, Disable & Rollback

- **Visible failure alerting:** `OnFailure=sovworks-qa-routine-alert.service` runs `/usr/local/sbin/sov-qa-routine-alert` as `sovworks-review`, posting a 15-minute-deduped alert handoff (`ref_id="qa-routine-pr-alert"`) to `hq` with systemd exit status and the tail of `/var/lib/sovworks/qa/routine_prs/last_tick.log`.
- **One-command disable:**
  ```bash
  sudo systemctl disable --now sovworks-qa-routine.timer
  ```
- **Rollback `sov-qa`:**
  ```bash
  sudo ln -sfn /opt/sovworks/sov-qa/<previous-sha12> /opt/sovworks/sov-qa/current
  ```
