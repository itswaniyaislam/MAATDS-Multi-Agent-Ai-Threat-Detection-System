# Demo walkthrough

## One-time setup

1. Copy `.env.example` to `.env`.
2. Set `JWT_SECRET` to a random value of at least 32 characters.
3. Set unique passwords of at least 12 characters for all three `SEED_*_PASSWORD` variables. Keep the file private.
4. Start MongoDB: `docker compose -f database/docker-compose.yml up -d`.
5. Run `npm install`, then `npm run seed`.
6. Start the frontend and API with `npm run dev`; wait for `GET http://localhost:4000/api/health` to show `db: "connected"`.

The demo works with `LLM_PROVIDER=none`, `WAZUH_MODE=mock`, and `SCANNER_MODE=mock`; no API keys or live security services are needed.

## Dashboard flow

1. Open `http://localhost:5173` and sign in with `SEED_ADMIN_EMAIL` and `SEED_ADMIN_PASSWORD`.
2. Run `npm run demo` in another terminal to seed and submit several example scenarios. Alternatively, use `GET /api/simulate/scenarios` and submit one with `POST /api/simulate/brute_force_ssh` using the bearer token.
3. Review alerts, incident details, evidence, timeline, agent findings, risk factors, and response recommendations in the dashboard/API.
4. Approve or reject a pending recommendation as an analyst/admin. Approved effects remain simulated and are written to local MongoDB records.
5. Try `brute_force_ssh`, `sql_injection`, `port_scan`, `xss_attempt`, `suspicious_login`, `aws_root_login`, `aws_access_key_created`, and `benign_noise`. The benign scenario should not create a threat incident.

The demo script pauses between scenarios to allow the asynchronous agent pipeline to finish. Running it again reuses/upserts seeded users and endpoint records, but it does not clear historical events or incidents.

## Optional integrations

- Wazuh live mode requires manager API and Indexer URLs/credentials. Set `WAZUH_MODE=live`; configure polling explicitly with `WAZUH_POLL_ENABLED=true`.
- LLM enrichment requires `LLM_PROVIDER` and the provider key/model. Keep `none` for fully deterministic operation.
- Live scanning requires Nuclei installed, `SCANNER_MODE=live`, and an exact target entry in `SCAN_ALLOWLIST`. Only scan assets you are authorized to assess.

## CLI

Submit a single scenario against the running API:

```powershell
$env:SIMULATOR_TOKEN = "<admin-or-analyst-jwt>"
npm run simulate -- brute_force_ssh
```

The CLI uses `API_URL` (default `http://localhost:4000`). Never put a real credential or token in source control.
