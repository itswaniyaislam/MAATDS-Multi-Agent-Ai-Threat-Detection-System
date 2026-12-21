
import json
from pathlib import Path

from agents.detection_agent.alert_processor import (
    process_alert,
    load_indicators
)
from agents.investigation_agent.investigation import investigate_alert
from agents.risk_analysis_agent.risk_analyzer import calculate_risk
from agents.response_agent.response_recommender import recommend_response


BASE_DIR = Path(__file__).resolve().parent


def run_maatds_pipeline(raw_alert=None):
    """Execute all four MAATDS agents in sequence."""

    if raw_alert is None:
        sample_file = BASE_DIR / "samples" / "sample_alert.json"

        with open(sample_file, "r", encoding="utf-8") as file:
            raw_alert = json.load(file)

    indicators = load_indicators()

    detection_result = process_alert(raw_alert, indicators)

    investigation_result = investigate_alert(detection_result)

    risk_result = calculate_risk(
        detection_result,
        investigation_result
    )

    response_result = recommend_response(
        detection_result,
        investigation_result,
        risk_result
    )

    return {
        "detection": detection_result,
        "investigation": investigation_result,
        "risk_analysis": risk_result,
        "response_recommendation": response_result
    }


if __name__ == "__main__":
    try:
        result = run_maatds_pipeline()
        print("\n========== MAATDS COMPLETE ANALYSIS ==========")
        print(json.dumps(result, indent=4))

    except Exception as error:
        print(f"Pipeline Error: {error}")
