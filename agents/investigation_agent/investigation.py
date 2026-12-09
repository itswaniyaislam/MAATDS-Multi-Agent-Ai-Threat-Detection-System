
import json
from pathlib import Path

from detection_agent.alert_processor import (
    process_alert,
    load_indicators
)


BASE_DIR = Path(__file__).resolve().parent.parent


def investigate_alert(alert):
    """
    Investigate a processed security alert
    and prepare an investigation summary.
    """

    threat_data = alert.get("threat_intelligence", {})

    matched_ips = threat_data.get("matched_ips", [])
    matched_domains = threat_data.get("matched_domains", [])

    observations = []

    if matched_ips:
        observations.append(
            f"Source or destination IP matched test indicators: "
            f"{', '.join(matched_ips)}"
        )

    if matched_domains:
        observations.append(
            f"Domain matched test indicators: "
            f"{', '.join(matched_domains)}"
        )

    if not threat_data.get("match_found", False):
        observations.append(
            "No matching IP or domain found in the local test list. "
            "This does not establish that the activity is safe."
        )

    missing_context = []

    if not alert.get("source_ip"):
        missing_context.append("Source IP information")

    if not alert.get("destination_ip"):
        missing_context.append("Destination IP information")

    if not alert.get("timestamp"):
        missing_context.append("Event timestamp")

    if not alert.get("agent_name"):
        missing_context.append("Agent identification")

    investigation = {
        "alert_id": alert.get("rule_id"),
        "investigation_status": (
            "requires_analyst_review"
            if threat_data.get("match_found")
            else "initial_analysis_completed"
        ),
        "summary": (
            f"Investigation of alert: "
            f"{alert.get('description', 'Unknown event')}"
        ),
        "evidence": {
            "source_ip": alert.get("source_ip"),
            "destination_ip": alert.get("destination_ip"),
            "matched_ips": matched_ips,
            "matched_domains": matched_domains
        },
        "observations": observations,
        "timeline": [
            {
                "timestamp": alert.get("timestamp"),
                "event": alert.get("description")
            }
        ],
        "additional_context_required": missing_context
    }

    return investigation


def main():

    sample_file = BASE_DIR / "samples" / "sample_alert.json"

    with open(sample_file, "r", encoding="utf-8") as file:
        raw_alert = json.load(file)

    indicators = load_indicators()

    processed_alert = process_alert(raw_alert, indicators)

    result = investigate_alert(processed_alert)

    print("\n===== MAATDS INVESTIGATION AGENT =====")
    print(json.dumps(result, indent=4))


if __name__ == "__main__":
    main()
