# SovWorks Delivery Pipeline Statechart

```mermaid
stateDiagram-v2
    [*] --> backlog
    backlog --> ready : lint_story PASS (else pause_sprint)
    ready --> in_progress : author_story starts (sovworks-author)
    in_progress --> in_review : local bwrap tests + size_gate + test_gate + red_green PASS -> push & PR

    state in_review {
        [*] --> ci_wait : mirror_sync -> wait App-15368 CI
        ci_wait --> rework : CI fail (attempt < max)
        ci_wait --> cross_family_review : CI PASS
        cross_family_review --> cross_family_review : retryable (infra / ungrounded / out_of_scope, max 2x)
        cross_family_review --> rework : grounded CHANGES_REQUESTED (attempt < max)
        rework --> ci_wait : incremental commit + explicit --force-with-lease -> scoped re-review
        cross_family_review --> shipping : App-6105695 APPROVE
        shipping --> oracle_gate : merge + deploy + live smoke + record_delivery + record_review_merge + provenance.json
    }

    in_review --> paused : exhaustion / retryable fail / deploy or smoke fail / oracle fail (+ needs-mark label)
    in_review --> verified : oracle Explore-Freeze-Replay PASS (0 blockers)
    verified --> done : human sign_approval (content-bound SHA256)
    done --> [*]
```

## Principal Ownership (Anti-Impersonation Split)
- **`sovworks-author` (`agile`):** `lint_story`, `author_story` (`request_review`, author test evidence), `transition_story`, `pause_sprint`.
- **`sovworks-review` (`agile_reviewer`, non-author family):** `review_pr` (`claim_review`, `record_review_verdict`), `ship_pr` (smoke `record_evidence`, `record_delivery`, `record_review_merge`), and `run_oracle` (observations, feedback stories).

