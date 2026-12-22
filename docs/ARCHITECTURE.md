# Architecture

## Data flow

```text
Wazuh / syslog / CloudTrail / simulator
                    |
          normalization and storage
                    |
     MongoDB events, alerts, endpoints
                    |
 detection -> investigation -> risk -> response recommendation
                    |
 incidents, evidence, timeline, agent runs, recommendations
                    |
        authenticated Express API
                    |
          existing React dashboard
```

The Vite app is rooted at the repository root. The React UI remains in `src/`; the `/api` development proxy targets the Express service at `localhost:4000`. The backend is under `backend/src/`, and agent logic is under `agents/`.

## Backend boundaries

- `backend/src/routes/` exposes the HTTP API; Zod validates request data and the centralized error middleware formats failures.
- `backend/src/models/` defines the Mongoose collections and indexes.
- `backend/src/services/` contains normalization, persistence, audit, scanner, simulator, Wazuh, report, and incident workflows.
- `agents/` runs the deterministic detection, investigation, risk, and recommendation stages. A bounded queue processes alerts with concurrency two and deduplicates concurrent work for shared IP, host, or user identities.
- `database/docker-compose.yml` provides the local MongoDB service and optional Mongo Express UI.

## Agent and safety model

Rules provide the baseline result. Optional LLM enrichment uses the selected provider and validates structured output with Zod; unavailable providers, invalid responses, or missing keys fall back to rules. Sensitive text is masked before external model calls. Agent runs persist the input hash, output, source, and latency for analyst review.

Recommendations are persisted as `pending`, and an admin or analyst must approve or reject them. Approval can only invoke the local simulated executor; for example, a simulated IP block is stored in `blocked_ips`. No command from model output is executed. Sensitive changes are written to `audit_logs`.

Scanning defaults to mock findings. Both mock and live scans require an exact `SCAN_ALLOWLIST` match. Live mode invokes Nuclei as a fixed executable with fixed arguments and a timeout; it does not use a shell.

## Runtime configuration

Copy `.env.example` to `.env`. `backend/src/config/env.js` validates and normalizes environment settings at startup. Set a random `JWT_SECRET` (at least 32 characters) and unique seed passwords. The server reports MongoDB state at `GET /api/health`; an API process can start while MongoDB is still connecting, so wait for `db: "connected"` before using data routes.

`WAZUH_MODE=mock`, `LLM_PROVIDER=none`, `WAZUH_POLL_ENABLED=false`, and `SCANNER_MODE=mock` keep a demo deterministic and offline. Configure credentials and allowlists only when intentionally connecting live integrations.
