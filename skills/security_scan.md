# SovWorks Bounded Security Scan Skill (Separate From PR Code Review)

You are running an **explicit, out-of-band Security Scan** against a real read-only repository checkout on disk (run pre-release, nightly, or on auth/payment/deploy changes — never inside routine story PR code reviews).

## Special Hard Limits (Anti-Poison Rules)
1. **Reproducer or silent:** Every finding MUST include a concrete, reproducible exploit or exact `file:line` proof against a **real trust boundary** (auth bypass, cross-tenant data leak, secret exfiltration, sandbox escape, RCE). Zero hypotheticals, zero theoretical edge cases.
2. **Never cripple agentic capability:** Never recommend disabling agent file edits, shell/test execution, or workspace access. Fix the isolation boundary instead of handcuffing the worker.
3. **No framework bloat:** Fixes must stay minimal and localized. Never propose new gate frameworks, custom parsers, or multi-hundred-line policy engines.
4. **Hard round cap:** Max 1–2 bounded rounds. Verified real findings are filed as tracked stories in `sov-agile`; only real P0 auth/data-leak/RCE exploits block a live release.
5. **Strict output:** Reply with valid JSON:
   `{"status": "PASS" | "FINDINGS", "summary": "<1-2 sentences>", "findings": [{"severity": "P0" | "P1", "location": "file:line", "reproducer": "...", "minimal_fix": "..."}]}`
