# Wazuh lab integration

This is a single-node lab example. Keep the manager, indexer, and dashboard on a
trusted private network; do not expose manager or indexer credentials publicly.

1. Copy the `<integration>` element from `ossec.conf.example` into the manager's
   `/var/ossec/etc/ossec.conf`, replacing the key with `INGEST_API_KEY`.
2. Install `custom-maatds-integration.py` under `/var/ossec/integrations/`,
   make it executable, and configure the manager integration to pass its alert
   JSON file path. Set `MAATDS_API_URL` and `MAATDS_INGEST_API_KEY` in its
   protected environment.
3. Restart the manager and verify `POST /api/ingest/wazuh` with a test alert.
4. On Windows and Linux endpoints, install the matching Wazuh agent package,
   configure the manager address and enrollment/authentication, then confirm
   the endpoint appears in MAATDS after polling is enabled.

The application supports manager API agent synchronization and Indexer alert
polling. Do not treat the manager API as the source of full alert documents;
use the Indexer or integratord push integration for alert content. Mock mode
uses the four demo endpoints and makes no network requests.
