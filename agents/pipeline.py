
import json
from pathlib import Path

from detection_agent.alert_processor import (
    process_alert,
    load_indicators
)

from investigation_agent.investigation import investigate_alert

from risk_analysis_agent.risk_analyzer import calculate_risk

from response_agent.response_recommender import recommend_response


BASE_DIR = Path(__file__).resolve().parent



def run_maatds_pipeline(raw_alert=None):
    """
    Execute all four MAATDS agents in sequence.

    Accepts an external alert or uses the sample alert.
    """

    # 1. Load sample alert if no external alert is provided
    if raw_alert is None:
        sample_file = BASE_DIR / "samples" / "sample_alert.json"

        with open(sample_file, "r", encoding="utf-8") as file:
            raw_alert = json.load(file)

    # 2. Load threat intelligence indicators
    indicators = load_indicators()

    # 3. Detection Agent
    detection_result = process_alert(raw_alert, indicators)

    # 4. Investigation Agent
    investigation_result = investigate_alert(detection_result)

    # 5. Risk Analysis Agent
    risk_result = calculate_risk(
        detection_result,
        investigation_result
    )

    # 6. Response Recommendation Agent
    response_result = recommend_response(
        detection_result,
        investigation_result,
        risk_result
    )

    # 7. Combine all results
    final_result = {
        "detection": detection_result,
        "investigation": investigation_result,
        "risk_analysis": risk_result,
        "response_recommendation": response_result
    }

    return final_result

    """
    Execute all four MAATDS agents in sequence.
    """

    # 1. Load Wazuh sample alert
    sample_file = BASE_DIR / "samples" / "sample_alert.json"

    with open(sample_file, "r", encoding="utf-8") as file:
        raw_alert = json.load(file)

    # 2. Load threat intelligence indicators
    indicators = load_indicators()

    # 3. Detection Agent
    detection_result = process_alert(raw_alert, indicators)

    # 4. Investigation Agent
    investigation_result = investigate_alert(detection_result)

    # 5. Risk Analysis Agent
    risk_result = calculate_risk(
        detection_result,
        investigation_result
    )

    # 6. Response Recommendation Agent
    response_result = recommend_response(
        detection_result,
        investigation_result,
        risk_result
    )

    # 7. Combine all agent outputs
    final_result = {
        "detection": detection_result,
        "investigation": investigation_result,
        "risk_analysis": risk_result,
        "response_recommendation": response_result
    }

    return final_result


if __name__ == "__main__":

    try:
        result = run_maatds_pipeline()

        print("\n========== MAATDS COMPLETE ANALYSIS ==========")
        print(json.dumps(result, indent=4))

    except Exception as error:
        print(f"Pipeline Error: {error}")
