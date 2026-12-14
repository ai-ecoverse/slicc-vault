# AGENTS.md

Integration tests (test/integration) specify behaviour; each behaviour change comes with one. README.md is for people: update it when what users see or type changes. Design: secrets-tokens-design.md rev 4, slicc-agent-plan.

- Only `forward` (by a rule), `materializeConsume` (by an `[exec]` grant), `sessionMaterialize` (by a session rule, §3.19), `egress` (a refresh) and `sealed` `ask` (a consented reveal) may hand a value to the page. On the agent port only `model` and `mcp` may, in the prepared request's head for their own URLs, sent at once; never logged, stored, retried or shown. No value ever reaches the model.
- No third-party runtime JS in src/: CSS-only Spectrum 2; only ai-ecoverse packages from the shared pipeline, exact-pinned and bundled.
- No comments in any file. Only README.md and AGENTS.md as docs.
- Unit tests (gitignored test/unit/) cover every changed line of src/ (`npm run test:unit`).
- `npm run lint` and `build` must pass. Conventional commits.
