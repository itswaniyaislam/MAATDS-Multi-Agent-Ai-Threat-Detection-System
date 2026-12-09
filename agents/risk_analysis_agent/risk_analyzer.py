
import json
from pathlib import Path

from detection_agent.alert_processor import (
    process_alert,
    load_indicators
)

from investigation_agent.investigation import investigate_alert


BASE_DIR = Path(__file__).resolve().parent.parent


def calculate_risk(alert, investigation):
    """
    Calculate security risk using alert severity
    and investigation findings.
    """

    severity = alert.get("severity", 0) or 0

    threat_data = alert.get("threat_intelligence", {})
    match_found = threat_data.get("match_found", False)

    # Calculate base risk from Wazuh severity (0-15)
    risk_score = (severity / 15) * 100

    # Increase risk if an IOC match is found
    if match_found:
        risk_score += 20

    # Reduce score slightly if severity is very low
    risk_score = min(round(risk_score), 100)

    # Assign risk level
    if risk_score >= 80:
        risk_level = "Critical"
    elif risk_score >= 60:
        risk_level = "High"
    elif risk_score >= 35:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "alert_severity": severity,
        "threat_intelligence_match": match_found,
        "investigation_status": investigation.get(
            "investigation_status"
        ),
        "requires_analyst_review": (
            risk_level in ["High", "Critical"] or match_found
        )
    }


def main():

    sample_file = BASE_DIR / "samples" / "sample_alert.json"

    with open(sample_file, "r", encoding="utf-8") as file:
        raw_alert = json.load(file)

    indicators = load_indicators()

    processed_alert = process_alert(raw_alert, indicators)

    investigation = investigate_alert(processed_alert)

    
def calculate_risk(alert, investigation):
    """
    Calculate security risk using Wazuh severity
    and threat intelligence findings.

    Current prototype formula:
    Base Score = (Severity / 15) * 100
    IOC Match Bonus = 20
    Maximum Score = 100
    """

    if not isinstance(alert, dict):
        raise ValueError("Alert must be a dictionary.")

    if not isinstance(investigation, dict):
        raise ValueError("Investigation must be a dictionary.")

    # Validate severity
    try:
        severity = float(alert.get("severity", 0) or 0)
    except (ValueError, TypeError):
        raise ValueError("Alert severity must be numeric.")

    if not 0 <= severity <= 15:
        raise ValueError("Severity must be between 0 and 15.")

    # Threat intelligence information
    threat_data = alert.get("threat_intelligence") or {}

    if not isinstance(threat_data, dict):
        raise ValueError("Threat intelligence must be a dictionary.")

    match_found = bool(threat_data.get("match_found", False))

    # Calculate base risk
    base_score = (severity / 15) * 100

    # Add IOC match bonus
    if match_found:
        base_score += 20

    # Keep score within 0-100
    risk_score = min(round(base_score), 100)

    # Determine risk level
    if risk_score >= 80:
        risk_level = "Critical"
    elif risk_score >= 60:
        risk_level = "High"
    elif risk_score >= 35:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "alert_severity": severity,
        "threat_intelligence_match": match_found,
        "investigation_status": investigation.get(
            "investigation_status"
        ),
        "requires_analyst_review": (
            risk_level in ["High", "Critical"] or match_found
        )
    }


    print("\n===== MAATDS RISK ANALYSIS AGENT =====")
    print(json.dumps(result, indent=4))


if __name__ == "__main__":
    main()
