# API reference

Base URL in development: `http://localhost:4000`. Protected routes require `Authorization: Bearer <JWT>`. Login returns a token and a public user record. `viewer` is read-only; `analyst` and `admin` can perform analyst operations; account administration is admin-only. JSON errors use `{ "error": { "code": "...", "message": "..." } }`.

List routes use `page` and `limit` where noted (defaults 1 and 20; maximum 100). Responses generally include `items` and pagination metadata.

## Health and access

| Method | Path | Access / purpose |
| --- | --- | --- |
| GET | `/api/health` | Public; API uptime and MongoDB connection state |
| POST | `/api/auth/login` | Public; `{ email, password }` |
| POST | `/api/auth/register` | Public; `{ name, email, password }`; new accounts are viewers and pending unless `SIGNUP_AUTO_APPROVE=true` |
| GET | `/api/auth/me` | Authenticated; current user |
| GET | `/api/users?page&limit` | Admin; list users |
| PATCH | `/api/users/:id` | Admin; update `role` and/or `status` |

## Events, alerts, and dashboard

| Method | Path | Access / purpose |
| --- | --- | --- |
| POST | `/api/ingest/wazuh` | Ingest key via `x-ingest-key`; accepts a Wazuh alert or `{ alerts: [...] }` |
| POST | `/api/ingest/syslog` | Accepts plain-text lines or `{ message, host?, timestamp? }` |
| POST | `/api/ingest/cloudtrail` | Accepts a CloudTrail event or event batch |
| GET | `/api/simulate/scenarios` | Public; list deterministic scenarios |
| POST | `/api/simulate/:scenario` | Admin/analyst; run a scenario |
| GET | `/api/dashboard/summary` | Authenticated; dashboard counters and weekly deltas |
| GET | `/api/dashboard/activity?range=7d` | Authenticated; twelve activity buckets |
| GET | `/api/dashboard/severity` | Authenticated; alert counts by severity |
| GET | `/api/alerts?search&severity&status&page&limit` | Authenticated; searchable alerts; comma-separated statuses accepted |
| GET | `/api/alerts/:id` | Authenticated; alert detail |
| PATCH | `/api/alerts/:id/status` | Admin/analyst; `status: Open|Investigating|Resolved` |
| GET | `/api/threats/summary` | Authenticated; threat counts and top sources |
| GET | `/api/endpoints` | Authenticated; Wazuh endpoint agents |
| GET | `/api/logs?source&q&page&limit` | Authenticated; normalized event log |

## Incidents and recommendations

| Method | Path | Access / purpose |
| --- | --- | --- |
| GET | `/api/incidents?status&severity&search&page&limit` | Authenticated; incident list |
| GET | `/api/incidents/:id` | Authenticated; detail, alerts, timeline, evidence, recommendations, agent runs |
| PATCH | `/api/incidents/:id/status` | Admin/analyst; advance through `open → investigating → contained → resolved → closed` |
| POST | `/api/incidents/:id/notes` | Admin/analyst; `{ text }` |
| POST | `/api/incidents/:id/evidence` | Admin/analyst; `{ text, title? }` |
| POST | `/api/incidents/:id/analyze` | Admin/analyst; rerun the analysis pipeline for linked alerts |
| PATCH | `/api/recommendations/:id` | Admin/analyst; `{ decision: approved|rejected, comment? }`; approved execution is simulated only |

Incident IDs such as `INC-001` and alert IDs such as `ALT-001` can be used where supported; MongoDB ObjectIds are also accepted by detail routes.

## Vulnerabilities and reports

| Method | Path | Access / purpose |
| --- | --- | --- |
| GET | `/api/vulnerabilities/summary` | Authenticated; severity counts |
| GET | `/api/vulnerabilities?severity&host&page&limit` | Authenticated; vulnerability list |
| POST | `/api/scans` | Admin/analyst; `{ target }`, exact `SCAN_ALLOWLIST` match required |
| GET | `/api/scans/status` | Authenticated; scan counts by status |
| GET | `/api/scans/:id` | Authenticated; scan and findings |
| GET | `/api/reports/summary` | Authenticated; overall event and incident counts |
| POST | `/api/reports/generate` | Admin/analyst; `{ from, to }` ISO-compatible dates; persists aggregate report |
| GET | `/api/incidents/:id/report?format=json\|html\|pdf` | Authenticated; incident report with timeline, evidence, findings, recommendations, risk factors, response time, and disclaimer |

## AI transparency

| Method | Path | Access / purpose |
| --- | --- | --- |
| GET | `/api/ai-agents` | Authenticated; four agent summaries and rule-fallback rate |
| GET | `/api/ai-agents/runs?incidentId&page&limit` | Authenticated; persisted agent runs |

## Notes

- All requests and responses are JSON except plain-text syslog ingestion and HTML/PDF report formats.
- Syslog and CloudTrail ingestion currently do not require the Wazuh ingest key. Restrict their network exposure at the deployment boundary.
- `GET /api/simulate/scenarios` is public; scenario execution is authenticated.
