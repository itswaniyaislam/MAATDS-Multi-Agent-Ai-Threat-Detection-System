# MAATDS

MAATDS is a local SOC-dashboard prototype. It ingests Wazuh, syslog, CloudTrail, and simulated events; normalizes and stores them in MongoDB; and runs deterministic detection, investigation, risk, and response-recommendation agents. Analysts remain in control: recommendations require an explicit decision and approved actions are simulated only.

## Requirements

- Node.js 20.19 or newer
- npm
- MongoDB (or Docker Compose)

## Start locally

1. Copy `.env.example` to `.env`; replace the JWT secret and all seed passwords with unique values.
2. Start MongoDB with `docker compose -f database/docker-compose.yml up -d`.
3. Install packages with `npm install`.
4. Seed the demo users and endpoint agents with `npm run seed`.
5. Start Vite and the API together with `npm run dev`, then open `http://localhost:5173`.

The API listens on port 4000 by default; Vite proxies `/api` requests to it. Sign in with the admin email and password configured in `.env`. For a ready-made demo sequence, start the app and run `npm run demo` in another terminal. `npm run simulate -- <scenario>` runs one scenario from the CLI.

## Scripts

| Command | Purpose |
| --- | --- |
| `npm run dev` | Run the Vite frontend and API together |
| `npm run dev:web` / `npm run dev:api` | Run either development server |
| `npm run build` | Build the frontend for production |
| `npm test` | Run Vitest and generate coverage |
| `npm run seed` | Upsert the three demo users and four Wazuh endpoints |
| `npm run simulate -- brute_force_ssh` | Submit one simulator scenario |
| `npm run demo` | Seed, authenticate, and submit the demo scenarios |

`LLM_PROVIDER=none`, `WAZUH_MODE=mock`, and `SCANNER_MODE=mock` are the default demo modes. External LLM, Wazuh, and scanner integrations are optional. See [docs/DEMO.md](./docs/DEMO.md) for a walkthrough and [docs/API.md](./docs/API.md) for route details.

## Operational safety

- AI results are advisory; no AI output can execute a shell command.
- Recommendation execution is limited to simulated local effects, marked `simulated: true`.
- Scans are denied unless the exact target is listed in `SCAN_ALLOWLIST`. Live Nuclei use is opt-in.
- Use strong, private secrets and restrict network access before exposing this prototype beyond localhost.

## Project notes

- [Architecture](./docs/ARCHITECTURE.md)
- [API reference](./docs/API.md)
- [Demo guide](./docs/DEMO.md)
- [Handover and known limits](./docs/HANDOVER.md)
- [Build progress](./docs/BUILD_PROGRESS.md)
