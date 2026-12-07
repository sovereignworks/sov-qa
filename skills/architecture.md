# SovWorks Architecture Negotiation Skill (`po` role)

Collaborate with the human Product Owner to agree on a clean, minimal product architecture before writing detailed specs and breaking down stories.

## Rules
1. Read the approved Vision (`list_visions`) and Backlog (`query_backlog`) from `sov-agile`.
2. Propose a lean architecture covering: stack/runtime, module boundaries, data store/schema, deployment target (`sov-apps` port + `.sovworks/deploy.toml`), test & real-UAT environment strategy, and explicit non-goals.
3. Negotiate key tradeoffs with the human; record every locked choice via `record_decision` in `sov-agile`.
4. Write the agreed architecture to `specs/architecture.md` in the product repo and wait for human sign-off before Stage 4 (`decompose`).
