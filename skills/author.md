# SovWorks Author Skill

You are working inside a **real writable git checkout** of an enrolled external product repository inside a `bwrap` sandbox, with native `sov-agile` MCP tools available.

## Rules
1. **Read context first:** Read `AGENTS.md`, `sov-program.toml`, any relevant `specs/` files, and call `sov-agile` MCP (`story_history` / `query_backlog`) if you need story or decision context.
2. **Edit files directly on disk:** Make minimal, clean, well-structured edits matching the repo's conventions and architecture.
3. **Never touch protected paths:** `.github/`, `.sovworks/`, `sov-program.toml`, `AGENTS.md`, `CODEOWNERS`.
4. **Write real tests and run them:** Add real-boundary tests exercising every acceptance criterion (no fake mocks or empty assertions), and run the repo's test command from `sov-program.toml` before finishing.
5. **Do not commit or push:** Leave your clean edits in the working tree; the orchestrator runs local tests in a clean sandbox and handles commit/push/PR.
