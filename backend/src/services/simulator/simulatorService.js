import { saveNormalizedEvents } from "../ingestion/ingestService.js";
import { scenarios } from "./scenarios.js";

export async function runScenario(name) {
  const scenario = scenarios[name];
  if (!scenario) {
    const error = new Error(`Unknown simulation scenario: ${name}`);
    error.statusCode = 404;
    error.code = "SCENARIO_NOT_FOUND";
    throw error;
  }

  const results = await saveNormalizedEvents(scenario.build());
  const alertsById = new Map();
  for (const { alert } of results) {
    if (alert) alertsById.set(String(alert._id), alert);
  }

  return {
    scenario: name,
    generatedEvents: results.length,
    alerts: [...alertsById.values()].map((alert) => ({
      id: alert.id,
      threat: alert.threat,
      severity: alert.severity,
      status: alert.status
    }))
  };
}
