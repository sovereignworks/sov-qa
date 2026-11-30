# sov-qa

Bounded **Red–Blue Adversarial QA Loop** for SovereignWorks.

- Enforces **"no reproducer, no bug"**: every attacker finding must supply a runnable reproducer that fails inside a secret-scrubbed isolated sandbox before it is recorded.
- Deduplicates findings by deterministic failure fingerprint.
- Hard-forbids running against `prod` (`target_env` must be `test` or `uat`).
- Pure Python 3.12 stdlib core; configured per application via `sov-program.toml`.
