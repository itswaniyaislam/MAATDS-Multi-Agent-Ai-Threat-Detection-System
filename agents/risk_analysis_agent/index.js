import { z } from "zod";
import { complete } from "../llm/complete.js";
import { LLMUnavailable } from "../llm/errors.js";

const explanationSchema = z.object({ explanation: z.string().min(1).max(500) });

const severityForScore = (score) => {
  if (score >= 80) return "Critical";
  if (score >= 60) return "High";
  if (score >= 35) return "Medium";
  return "Low";
};

export async function analyzeRisk({ alert, detection, events, endpoint }) {
  const relatedCount = Math.max(1, events.length);
  const factors = {
    ruleLevel: Math.min(20, (Math.max(0, ...events.map((item) => item.rule?.level || 0)) / 15) * 20),
    assetCriticality: Math.min(
      20,
      Number(endpoint?.metadata?.criticality ?? (endpoint ? 12 : 5))
    ),
    correlatedAlerts: Math.min(20, relatedCount * 4),
    successfulAccessAfterFailures: detection.factors?.successAfterFailures
      ? Math.min(15, detection.factors.failedLogins * 3)
      : 0,
    internetFacing: events.some((item) => item.raw?.internetFacing) ? 10 : 0,
    confidence: Math.round(Math.max(0, Math.min(1, detection.confidence)) * 20)
  };
  const score = Math.max(
    0,
    Math.min(100, Math.round(Object.values(factors).reduce((sum, value) => sum + value, 0)))
  );
  let explanation = `Risk score ${score}/100: ${Object.entries(factors)
    .map(([name, value]) => `${name} ${value}`)
    .join(", ")}.`;
  let source = "rules";

  try {
    const result = await complete({
      system: "Explain the supplied risk score using only the supplied factors. Return JSON with an explanation string.",
      prompt: JSON.stringify({ score, factors, threat: alert.threat }),
      schema: explanationSchema
    });
    explanation = result.explanation;
    source = "llm";
  } catch (error) {
    if (!(error instanceof LLMUnavailable)) throw error;
  }

  return { score, severity: severityForScore(score), factors, explanation, source };
}

export default { analyzeRisk };
