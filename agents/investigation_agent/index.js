import { z } from "zod";
import { complete } from "../llm/complete.js";
import { LLMUnavailable } from "../llm/errors.js";

const summarySchema = z.object({ summary: z.string().min(1).max(500) });

function extractIndicators(event) {
  const candidates = [
    event.srcIp,
    event.dstIp,
    event.host,
    event.user,
    event.raw?.url,
    event.raw?.command
  ];
  return candidates.filter((value) => typeof value === "string" && value.length);
}

export async function investigate(alert, events, relatedAlerts = []) {
  const sortedEvents = [...events].sort(
    (left, right) => new Date(left.timestamp) - new Date(right.timestamp)
  );
  const timeline = sortedEvents.map((event) => ({
    type: "event",
    description: event.message || event.action || "Security event",
    timestamp: new Date(event.timestamp),
    metadata: {
      eventId: event.eventId,
      source: event.source,
      severity: event.severity
    }
  }));
  timeline.push(
    ...relatedAlerts.map((item) => ({
      type: "related_alert",
      description: `${item.threat} (${item.id})`,
      timestamp: new Date(item.time),
      metadata: { alertId: item._id, severity: item.severity }
    }))
  );
  timeline.sort((left, right) => left.timestamp - right.timestamp);
  const evidence = sortedEvents.flatMap((event) =>
    extractIndicators(event).map((value) => ({
      type: "artifact",
      title: "Observed indicator",
      description: value,
      data: { eventId: event.eventId }
    }))
  );
  let summary = `${alert.threat} affected ${alert.ip || "an unknown source"} across ${sortedEvents.length} correlated event(s).`;
  let source = "rules";

  try {
    const enriched = await complete({
      system: "Summarize incident evidence accurately. Return only JSON with a summary string.",
      prompt: JSON.stringify({ threat: alert.threat, events: sortedEvents }),
      schema: summarySchema
    });
    summary = enriched.summary;
    source = "llm";
  } catch (error) {
    if (!(error instanceof LLMUnavailable)) throw error;
  }

  return {
    relatedAlertIds: [
      ...new Set([alert._id, ...relatedAlerts.map((item) => item._id)].map(String))
    ],
    timeline,
    evidence,
    summary,
    status: "investigating",
    source
  };
}
