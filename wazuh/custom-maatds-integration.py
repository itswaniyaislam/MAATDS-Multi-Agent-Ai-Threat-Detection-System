#!/usr/bin/env python3
import json
import os
import sys
import urllib.error
import urllib.request


def main():
    if len(sys.argv) < 2:
        raise SystemExit("Usage: custom-maatds-integration.py <wazuh-alert-json>")

    api_url = os.environ.get("MAATDS_API_URL", "http://127.0.0.1:4000")
    ingest_key = os.environ.get("MAATDS_INGEST_API_KEY", "")
    with open(sys.argv[1], "r", encoding="utf-8") as alert_file:
        alert = json.load(alert_file)

    request = urllib.request.Request(
        api_url.rstrip("/") + "/api/ingest/wazuh",
        data=json.dumps(alert).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "x-ingest-key": ingest_key,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            print(response.read().decode("utf-8"))
    except urllib.error.URLError as error:
        raise SystemExit("MAATDS ingestion request failed: " + str(error))


if __name__ == "__main__":
    main()
