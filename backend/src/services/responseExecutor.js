import { BlockedIp } from "../models/index.js";
import { appendTimeline } from "./incidentService.js";

export async function executeSimulatedRecommendation(recommendation, incident) {
  if (recommendation.simulated !== true) {
    throw new Error("Non-simulated response execution is forbidden.");
  }

  if (recommendation.action === "block_ip") {
    await BlockedIp.findOneAndUpdate(
      { ip: recommendation.target },
      {
        $set: {
          reason: recommendation.rationale,
          recommendationId: recommendation._id,
          simulated: true,
          blockedAt: new Date()
        }
      },
      { upsert: true, new: true, runValidators: true, setDefaultsOnInsert: true }
    );
  }

  await appendTimeline(incident._id, {
    type: "recommendation",
    description: `Simulated action ${recommendation.action} approved for ${recommendation.target}.`,
    actor: "analyst",
    createdBy: recommendation.decidedBy,
    metadata: {
      action: recommendation.action,
      target: recommendation.target,
      simulated: true
    }
  });
}
