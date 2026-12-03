# review_pack: the SovWorks review bar, as data

This is what RM-Aule checked by hand, written down as data, so that scripts, CI and an on-demand reviewer can apply it. Mark decided on 2026-12-03 (Agile 8a7bca18) to take persistent sessions out of routine PRs.

| File | What it is |
|---|---|
| `classes.json` | Code classes in strictness order: gate, security, broker-core, wiring, product, tests-only, docs. Each class has its bar (named checks) and a checklist of questions a reviewer must answer. |
| `evidence.json` | Rules for what counts as evidence (E1 to E12). Example: a "verified" claim needs the Actions run URL for the exact head sha plus the gate stage line. |
| `verdict.schema.json` | The JSON a reviewer returns: class, verdict, reviewer family and call_id, CI evidence, mutation survivors, live-smoke call ids, and findings. A GO with a blocking finding, or with CI not green, is invalid. |
| `cases/*.json` | 21 real catches from 2026-11-28 to 2026-12-02. Each has the input, the tempting wrong answer, the expected verdict, and the rule that decides it. |

## How a reviewer uses it
1. Classify every changed file with `classes.json`. The PR takes the strictest class among its files.
2. Check the author's claims against `evidence.json`. A claim without evidence gives `SKIP_UNVERIFIED`.
3. Run the class bar yourself: red on base by assertion, full suite, and mutation v3 where the class requires it.
4. Return one object that validates against `verdict.schema.json`.
5. GO is the merge bar. Done comes later: a live known-answer smoke on the test instance with call ids (`done_rule` in `classes.json`).

## How the pack is tested
Every case in `cases/` is a regression test for the reviewer. A reviewer (or a scripted check) given a case's input must reach `expected.verdict` and cite at least the rules in `expected.blocking_rules`.

A follow-up PR, authored by a non-Claude lane and reviewed by a different family, adds:
- the validator,
- a test that every `expected.blocking_rules` id exists in `classes.json` bars or `evidence.json`,
- a replay harness that runs the reviewer skill over the cases.

## Changing the bar
A change to the bar is a gate change: Mark merges it. Each new rule should name the incident or ruling that produced it (the `source` and `why` fields). That way we can tell later why it exists and whether it can go.
