# AGENTS.md — sov-qa

Product delivery orchestrator and deterministic verification gates for SovWorks Gen 5.1.

## Rule-to-Enforcer Table
| Rule | Deterministic Enforcer |
|---|---|
| Strict typing (`0` errors) | `pyright sov_qa` |
| Lint & formatting | `ruff check sov_qa tests` |
| Module import boundaries (`policy`, `http_util`, `test_gate`, `red_green` are pure leaves) | `tach check` (`tach.toml`) |
| Dead-code detection | `vulture sov_qa --min-confidence 80` |
| Hard LOC caps (`<=2500` src, `<=1500` test, `<=500`/file) | `python3 -W error -m sov_qa.policy size-gate --repo .` |
| AST test integrity & red-then-green | `python3 -W error -m sov_qa.test_gate tests/*.py` + `sov_qa.red_green` |
| Mutation testing on security & review gates | `mutmut run` on `sov_qa/policy.py` & `sov_qa/review.py` |
| Cross-repo zero-mock integration check | `/usr/local/bin/sov-integration-test` |
| Pipeline state machine invariants | `specs/statechart.md` + `tests/test_lifecycle_oracle_and_loop.py` |
