
import json
from pathlib import Path

from detection_agent.alert_processor import (
    process_alert,
    load_indicators
)

from investigation_agent.investigation import investigate_alert

from risk_analysis_agent.risk_analyzer import calculate_risk


BASE_DIR = Path(__file__).resolve().parent.parent


def recommend_response(alert, investigation, risk):
    """
    Generate security response recommendations
    based on investigation and risk analysis.
    """

    recommendations = []

    severity = alert.get("severity", 0) or 0
    description = (alert.get("description") or "").lower()

    threat_data = alert.get("threat_intelligence", {})

    if threat_data.get("match_found"):
        recommendations.append(
            "Verify the suspicious IP or domain using "
            "reliable threat intelligence sources."
        )

    if "authentication" in description or "login" in description:
        recommendations.append(
            "Review authentication logs and check "
            "for repeated failed login attempts."
        )

    if risk.get("risk_level") in ["Critical", "High"]:
        recommendations.append(
            "Prioritize this alert for immediate analyst investigation."
        )

    if investigation.get("additional_context_required"):
        recommendations.append(
            "Collect additional security logs and missing event information."
        )

    if not recommendations:
        recommendations.append(
            "Continue monitoring and collect additional "
            "evidence if suspicious activity continues."
        )

    return {
        "alert_id": alert.get("rule_id"),
        "risk_level": risk.get("risk_level"),
        "risk_score": risk.get("risk_score"),
        "recommendations": recommendations,
        "approval_required": True,
        "automatic_response_enabled": False,
        "message": "All response actions require human analyst approval."
    }


def main():

    sample_file = BASE_DIR / "samples" / "sample_alert.json"

    with open(sample_file, "r", encoding="utf-8") as file:
        raw_alert = json.load(file)

    indicators = load_indicators()

    processed_alert = process_alert(raw_alert, indicators)

    investigation = investigate_alert(processed_alert)

    risk = calculate_risk(processed_alert, investigation)

    
def recommend_response(alert, investigation, risk):
    """
    Generate risk-based security response recommendations.
    All response actions require human analyst approval.
    """

    recommendations = []

    risk_level = (risk.get("risk_level") or "Low").strip().capitalize()

    threat_data = alert.get("threat_intelligence") or {}
    description = (alert.get("description") or "").lower()

    # Risk-level based recommendations
    risk_recommendations = {
        "Low": [
            "Continue monitoring the affected system.",
            "Review security logs for any unusual activity."
        ],

        "Medium": [
            "Investigate the suspicious activity further.",
            "Collect additional evidence and monitor the affected system."
        ],

        "High": [
            "Prioritize this alert for urgent analyst investigation.",
            "Assess possible containment measures to prevent further impact."
        ],

        "Critical": [
            "Escalate this incident immediately to the security analyst.",
            "Initiate the incident response procedure.",
            "Preserve relevant evidence and assess immediate containment options."
        ]
    }

    recommendations.extend(
        risk_recommendations.get(
            risk_level,
            ["Investigate the alert and verify its risk level."]
        )
    )

    # Threat intelligence recommendation
    if isinstance(threat_data, dict) and threat_data.get("match_found"):
        recommendations.append(
            "Verify the suspicious IP or domain using reliable threat intelligence sources."
        )

    # Authentication-related recommendation
    if "authentication" in description or "login" in description:
        recommendations.append(
            "Review authentication logs and check for repeated failed login attempts."
        )

    # Investigation-related recommendation
    if investigation.get("additional_context_required"):
        recommendations.append(
            "Collect additional security logs and missing event information."
        )

    return {
        "alert_id": alert.get("rule_id"),
        "risk_level": risk_level,
        "risk_score": risk.get("risk_score"),
        "recommendations": recommendations,
        "approval_required": True,
        "automatic_response_enabled": False,
        "message": "All response actions require human analyst approval."
    }


    print("\n===== MAATDS RESPONSE RECOMMENDATION AGENT =====")
    print(json.dumps(result, indent=4))


if __name__ == "__main__":
    main()
