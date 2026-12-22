import { z } from "zod";
import { complete } from "../llm/complete.js";
import { LLMUnavailable } from "../llm/errors.js";

const actionSchema = z.object({
  rationale: z.string().min(1).max(500)
});

export async function recommendResponse({ alert, detection }) {
  const candidates = [];
  if (alert.ip) {
    candidates.push({
      action: "block_ip",
      target: alert.ip,
      rationale: `Contain the source address associated with ${alert.threat}.`
    });
  }
  if (detection.user) {
    candidates.push({
      action: "disable_user",
      target: detection.user,
      rationale: "Temporarily restrict the implicated account for analyst review."
    });
    candidates.push({
      action: "reset_password",
      target: detection.user,
      rationale: "Require a credential reset after suspicious account activity."
    });
  }
  if (detection.host) {
    candidates.push({
      action: "isolate_host",
      target: detection.host,
      rationale: "Isolate the affected endpoint using the approved simulated workflow."
    });
  }
  candidates.push({
    action: "escalate",
    target: alert.id,
    rationale: "Escalate the incident to an analyst for review."
  });

  const actions = candidates.slice(0, 3).map((candidate) => ({
    ...candidate,
    confidence: Math.max(0.5, Math.min(0.99, detection.confidence)),
    status: "pending",
    executed: false,
    simulated: true
  }));
  let source = "rules";

  try {
    const result = await complete({
      system: "Provide a concise rationale for the recommended action. Return JSON with a rationale string.",
      prompt: JSON.stringify({
        action: actions[0].action,
        target: actions[0].target,
        threat: alert.threat,
        rationale: actions[0].rationale
      }),
      schema: actionSchema
    });
    actions[0].rationale = result.rationale;
    source = "llm";
  } catch (error) {
    if (!(error instanceof LLMUnavailable)) throw error;
  }

  return { recommendations: actions, source };
}

export default { recommendResponse };
