# sov-qa

Workflow orchestrator and deterministic verification gates for **SovWorks Gen 5.1**.

## Architecture Split
- **`sov-agent`** (private): stateless multi-family model execution broker (`127.0.0.1:18790`), `bwrap` workspace sandboxes, `lanes.json` policy, attestation ledger, and multi-family `council` CLI.
- **`sov-agile`** (private): PostgreSQL 17 product backlog, sprint approval state machine, SpecKit-lite story linter (`lint_story`), and role-scoped MCP server (`127.0.0.1:18780`).
- **`sov-qa`** (this repo): pure Python 3.12 stdlib product delivery orchestrator (`author`, `review`, `ship`, `loop`, `oracle`, `plan`) and deterministic gates (`policy`, `test_gate`, `red_green`), plus the canonical skill set in `skills/`.

## Core Invariants
- **External products only:** `policy.py` hard-blocks all internal SovWorks repos (`sov-qa`, `sov-agent`, `sov-agile`, `sov-templates`, `sov-console`, `sov-client`, `gateway-checks`).
- **Protected paths:** authors cannot touch `.github/`, `.sovworks/`, `sov-program.toml`, `AGENTS.md`, `CODEOWNERS`, `skills/`, or `rules/`.
- **Deterministic gates before review:** every product PR runs local tests inside `bwrap --unshare-net`, `size_gate`, AST `test_gate`, and sandboxed `red_green` before pushing.
- **Evidence-gated cross-family review:** `review.py` verifies broker `base_sha` and `patch_sha256` attestations, enforces a distinct non-author model family (2 families on sensitive paths), rejects ungrounded blocking findings, and posts App-ID-pinned `sov-qa/review` check-runs only.
- **Oracle-gated delivery:** `ship.py` requires App-ID-pinned CI + review check-runs, merges, deploys, smoke-verifies, and writes a lightweight `provenance.json` receipt. `loop.py` runs `oracle` Explore → Freeze → Replay *before* marking any story `verified`, pausing on failures or blockers.

See [`DECISIONS.md`](DECISIONS.md) for the explicit keep/retire inventory from the Gen 4 → Gen 5.1 lean rebuild.
