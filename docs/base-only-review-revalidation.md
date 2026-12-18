# Deterministic Base-Only Update Review Revalidation

Policy and operator specification for `sov_qa.base_revalidation` and its integration into `sov_qa.review_direct.review_direct_pr`.

## 1. Purpose

GitHub strict required status checks require a green `sov-qa/review` check run on the exact PR head SHA. When an already-approved PR is updated solely to include a newer target base (or retargeted to `main` after its reviewed stacked parent is integrated intact), running a third model round wastes budget and hits the bounded two-round cap (`review_round_cap_reached`).

This policy replaces ad-hoc manual overrides with permanent, fail-closed **deterministic revalidation** inside the canonical trusted review flow (`review_direct_pr`, invoked by `/usr/local/sbin/sov-qa-review-pr` and `sov_qa.routine_pr`).

## 2. Guarantees & Non-Goals

- **Zero model calls (`model_calls: 0`)** for a verified unchanged contribution on an updated base.
- **Preserves all existing controls:** GitHub strict branch protection, `gate-guard` (protected-path exact-head human approval), required reviewer App (`6105695`), cross-family independence, and complete audit history.
- **Preserves prior budget and attribution:** `approved_sha`, `base_sha`, `rounds_completed`, `attempts`, `max_rounds`, `last_reviewed_sha`, and `dissent_history` remain intact. Subsequent base refreshes always bind back to the **original** independently approved SHA and base.
- **Never lets a candidate approve itself:** enforces canonical reviewer families, `family != author_family`, matching `author_family` in the trusted App check run, and matching ledger binding.
- **Never bypasses holds:** PR hold labels (`hold`, `do-not-merge`, `wip`, `needs-human-decision`, etc.), revoked/held ledger entries, or any `awaiting_architect_decision` reason other than a sole `review_round_cap_reached` wrapper fail closed.

## 3. Required Proofs (All Must Pass)

1. **Live PR & scope eligibility:**
   - Open, non-draft PR, same repository (`head.repo.full_name == base.repo.full_name == repo`), no hold labels.
   - `expected_head_sha` (when supplied) matches the PR head SHA exactly.
   - Protected-path gate (`_check_direct_tamper_gate`) runs freshly on the new head SHA before revalidation.
2. **Original independent ledger evidence:**
   - Exact `task_key`, `pr_key`, and (when recorded) `author_family` match.
   - Non-empty valid `approved_sha` and original `base_sha`; `last_reviewed_sha` (when present) equals `approved_sha`; `approved_sha` is not in `rejected_shas`.
   - Status is `"approved"`, OR `"awaiting_architect_decision"` strictly when `architect_decision.reason == "review_round_cap_reached"`, `architect_decision.prior_sha == approved_sha`, and `task_key`/`pr_key` match (preserving historical resolved round-1 rejections in `dissent_history` while rejecting any other hold reason).
   - Latest `dissent_history` entry matches `approved_sha`, has `approved == True`, no unresolved `out_of_scope_critical_findings` or `conflicting_findings`, valid non-empty `call_id`s, canonical non-author families, and satisfies the current `required_reviewer_families(policy_paths)` count.
3. **Trusted reviewer App evidence:**
   - Latest `sov-qa/review` check run from App `6105695` on the original `approved_sha` is `completed` / `success`.
   - Summary explicitly matches `author_family` and lists `APPROVE` for every `(family, call_id)` seat from the ledger.
4. **Stacked parent retarget rule:**
   - When the PR base branch name changes from the recorded `base_ref`, revalidation is permitted **only** when the new target branch is `main` (the approved destination ref) and the reviewed parent commit (`old_base_sha`) is a verified ancestor of `new_base_sha` in the same repository mirror.
5. **Exact git ancestry & complete contribution proof (local bare mirror):**
   - All four commits (`old_base_sha`, `approved_sha`, `new_base_sha`, `new_head_sha`) exist in the local mirror.
   - `old_base_sha` is an ancestor of `approved_sha`.
   - `approved_sha` is an ancestor of `new_head_sha`.
   - `new_base_sha` is an ancestor of `new_head_sha` (target base included).
   - `old_base_sha` is an ancestor of `new_base_sha` (target base advanced cleanly or reviewed parent integrated intact).
   - `git diff-tree -r --raw --full-index --no-renames -z old_base_sha approved_sha` is non-empty and **byte-for-byte identical** to `new_base_sha..new_head_sha`: exact same paths, old/new file modes, preimage blob OIDs, postimage blob OIDs, and statuses (`A`/`D`/`M`/`T`).
   - Any conflict resolution edit, dropped file, added file, mode change, rename, or base overlap modifying a PR-touched file fails closed.
   - Every git-changed path is present in the PR file list checked by policy/tamper gates.
6. **Live ref recheck & idempotent retry handling:**
   - Re-fetches the live PR immediately before posting the `sov-qa/review` check run and writing the ledger; aborts retryably on any concurrent head/base/ref/hold/state change.
   - Computes `proof_sha256` over the full binding and contribution digest. If a trusted App `6105695` `sov-qa/review: success` check run with the same `proof_sha256` already exists on `new_head_sha`, it reuses that check ID without duplicating check runs.
   - Records the proof in `revalidation_history` and archives any adjudicated `review_round_cap_reached` wrapper under `archived_architect_decisions`.

## 4. Failure Classification

- **Retryable (does not alter ledger status):** `mirror_unavailable`, `mirror_commit_missing`, `base_revalidation_transient_error`, `live_pr_ref_changed`, `live_pr_not_open_or_draft`, `live_pr_hold_label_present`, `live_pr_cross_repo_mismatch`.
- **Fail-closed escalation (0 model calls):** `contribution_diff_changed`, `old_base_or_parent_not_integrated_in_target_base`, `approved_head_not_ancestor_of_new_head`, `target_base_not_included_in_new_head`, `retarget_destination_not_approved`, `trusted_review_check_missing`, `trusted_check_author_family_mismatch`, `trusted_check_seat_mismatch`, `ledger_candidate_self_approval`, `ledger_hold_ineligible:*`, `hold_label_present`, `cross_repo_pr_forbidden`, `pr_files_mismatch_with_git_diff`.

## 5. Operator Flow

1. Update the already-approved PR branch against current `main` (or retarget a stacked PR to `main` after its parent is merged via merge commit and update).
2. Ensure the local mirror contains the updated commits and invoke `sov-qa-review-pr` (or `review_direct_pr`) with the same `task_key` and `author_family`.
3. Verify the JSON output reports `approved: true`, `deterministic_revalidation: true`, `model_calls: 0`, and inspect `proof_sha256`, `contribution_sha256`, and `check_run_id`.
4. Merge only after fresh CI checks and GitHub strict ruleset checks are all green.
