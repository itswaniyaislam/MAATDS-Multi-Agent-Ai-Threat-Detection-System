# Build Progress

Phases are checked only after their implementation and focused tests pass.

- [ ] Phase 1 — Auth and user administration
- [ ] Phase 2 — Ingestion, normalization, and simulator
- [ ] Phase 3 — Wazuh integration and polling
- [ ] Phase 4 — AI agents, LLM layer, and orchestrator
- [ ] Phase 5 — Incident management and simulated recommendations
- [ ] Phase 6 — Dashboard and read APIs
- [ ] Phase 7 — Allowlisted vulnerability scanner
- [ ] Phase 8 — Reports and AI-agent transparency
- [ ] Phase 9 — Hardening and full test coverage
- [ ] Phase 10 — Frontend wiring without visual redesign
- [ ] Phase 11 — Documentation and handover

## Decisions and verification

- Tests use `mongodb-memory-server`; production data remains in the configured MongoDB instance.
- LLM and Wazuh integrations default to deterministic/mock operation and require explicit configuration for external services.
- Approved response recommendations are simulated only; scanner targets must exactly match `SCAN_ALLOWLIST`.
