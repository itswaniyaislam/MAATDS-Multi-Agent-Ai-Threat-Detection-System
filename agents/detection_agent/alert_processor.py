
import json
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent


def load_indicators():
    """Load test IP and domain indicators."""

    indicator_file = BASE_DIR / "threat_intelligence" / "test_indicators.json"

    with open(indicator_file, "r", encoding="utf-8") as file:
        return json.load(file)


def process_alert(alert, indicators):
    """Extract alert information and match threat indicators."""

    rule = alert.get("rule") or {}
    agent = alert.get("agent") or {}
    data = alert.get("data") or {}

    source_ip = data.get("srcip")
    destination_ip = data.get("dstip")
    domain = data.get("domain") or data.get("url")

    suspicious_ips = indicators.get("suspicious_ips", [])
    suspicious_domains = indicators.get("suspicious_domains", [])

    matched_ips = [
        ip for ip in [source_ip, destination_ip]
        if ip and ip in suspicious_ips
    ]

    matched_domains = [
        item for item in [domain]
        if item and item in suspicious_domains
    ]

    return {
        "timestamp": alert.get("timestamp"),
        "rule_id": rule.get("id"),
        "description": rule.get("description"),
        "severity": rule.get("level"),
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "agent_name": agent.get("name"),
        "agent_id": agent.get("id"),
        "threat_intelligence": {
            "matched_ips": matched_ips,
            "matched_domains": matched_domains,
            "match_found": bool(matched_ips or matched_domains)
        }
    }


def main():

    sample_file = BASE_DIR / "samples" / "sample_alert.json"

    with open(sample_file, "r", encoding="utf-8") as file:
        alert = json.load(file)

    indicators = load_indicators()

    result = process_alert(alert, indicators)

    print("\n===== MAATDS SECURITY ANALYSIS =====")
    print(json.dumps(result, indent=4))


if __name__ == "__main__":
    main()
