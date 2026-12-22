# Handover

## Implemented

- Vite/React dashboard with API-backed authentication and polling while preserving the existing dashboard styling.
- Express API with validated environment configuration, JWT roles, rate limits, structured logging, and centralized JSON errors.
- Mongoose-backed users, normalized events, alerts, incidents, endpoints, evidence, timeline, agent runs, recommendations, scans, vulnerabilities, simulated blocks, audit logs, and reports.
- Mock-first Wazuh, deterministic simulator, four rule-first agent stages, optional LLM enrichment, analyst workflow, allowlisted scanner, and report endpoints.
- Seed and demo scripts, MongoDB Compose configuration, test suites using `mongodb-memory-server`, and API/Postman references.

## Safety and deployment

This is a prototype, not a production SIEM or incident-response platform. Keep it on a trusted network, rotate all sample credentials, configure a strong JWT secret, and use TLS/reverse-proxy controls before exposing it. Restrict database access and backups. Configure `CORS_ORIGINS`, ingestion access controls, and `SCAN_ALLOWLIST` deliberately. Syslog and CloudTrail ingestion do not currently use the Wazuh ingest-key middleware.

The recommendation executor must remain simulated. Do not connect it to real blocking, host isolation, account disabling, shell execution, or other operational controls without a separate reviewed design and explicit safety gates. Live Nuclei scans can generate traffic and must only target authorized allowlisted systems.

## Known limitations

- Wazuh mock data and simulator events are for demonstration. Live Wazuh deployments may need version-specific API/index mappings and operational tuning.
- LLM enrichment is optional and provider-specific; deterministic rules remain the fallback.
- Dashboard visual layout is intentionally retained; data quality depends on incoming event mapping.
- `npm run demo` uses delays between submitted scenarios because agent processing is asynchronous.
- MongoDB must be reachable for data APIs and seed operations. Check `/api/health` before exercising the app.

## Validation status

See [BUILD_PROGRESS.md](./BUILD_PROGRESS.md). A phase is only marked complete there after its required checks pass. Do not treat authored tests or a successful frontend bundle as proof that the full integration suite passed.
