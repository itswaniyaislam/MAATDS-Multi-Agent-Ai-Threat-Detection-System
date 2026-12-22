import { createHash } from "node:crypto";
import PQueue from "p-queue";
import { AgentRun, Alert, Endpoint, Event, Evidence, Incident, Recommendation, TimelineEntry } from "../backend/src/models/index.js";
import { analyzeThreat } from "./detection_agent/index.js";
import { investigate } from "./investigation_agent/index.js";
import { analyzeRisk } from "./risk_analysis_agent/index.js";
import { recommendResponse } from "./response_agent/index.js";
import { logger } from "../backend/src/utils/logger.js";

const queue = new PQueue({ concurrency: 2 });
const inFlight = new Map();
const identityLocks = new Map();

async function acquireIdentityLocks(alert) {
  const keys = [
    ["host", alert.host],
    ["ip", alert.ip],
    ["user", alert.user]
  ]
    .filter(([, value]) => value)
    .map(([type, value]) => `${type}:${value}`)
    .sort();
  if (!keys.length) keys.push(`alert:${alert._id}`);

  const releases = [];
  for (const key of keys) {
    const previous = identityLocks.get(key) || Promise.resolve();
    let unlock;
    const current = new Promise((resolve) => {
      unlock = resolve;
    });
    identityLocks.set(key, current);
    await previous;
    releases.push(() => {
      unlock();
      if (identityLocks.get(key) === current) identityLocks.delete(key);
    });
  }
  return () => releases.reverse().forEach((release) => release());
}

function hashSnapshot(value) {
  return createHash("sha256").update(JSON.stringify(value)).digest("hex");
}

async function storeRun({ agent, alert, incident, input, result }) {
  const { source = "rules", ...output } = result;
  await AgentRun.create({
    agent,
    alertId: alert._id,
    incidentId: incident?._id,
    inputSnapshotHash: hashSnapshot(input),
    output,
    source,
    latencyMs: Math.max(0, Math.round(result.latencyMs || 0))
  });
}

export async function runPipeline(alertId) {
  const alert = await Alert.findById(alertId);
  if (!alert) {
    const error = new Error("Alert not found.");
    error.statusCode = 404;
    error.code = "ALERT_NOT_FOUND";
    throw error;
  }

  const previous = await Incident.findOne({ alertIds: alert._id });
  if (previous) return previous;

  const eventIds = alert.eventIds || [];
  const events = await Event.find({ _id: { $in: eventIds } }).sort({ timestamp: 1 });
  if (!events.length) return null;

  const latest = events[events.length - 1].toObject();
  const conditions = [
    ...(latest.srcIp ? [{ srcIp: latest.srcIp }] : []),
    ...(latest.host ? [{ host: latest.host }] : []),
    ...(latest.user ? [{ user: latest.user }] : [])
  ];
  const rangeStart = new Date(latest.timestamp.getTime() - 30 * 60 * 1000);
  const relatedAlertConditions = [
    ...(alert.ip ? [{ ip: alert.ip }] : []),
    ...(alert.host ? [{ host: alert.host }] : []),
    ...(alert.user ? [{ user: alert.user }] : [])
  ];
  const [contextEvents, relatedAlerts] = await Promise.all([
    Event.find({
      timestamp: {
        $gte: rangeStart,
        $lte: latest.timestamp
      },
      ...(conditions.length ? { $or: conditions } : {})
    }).sort({ timestamp: 1 }),
    Alert.find({
      _id: { $ne: alert._id },
      time: { $gte: rangeStart, $lte: latest.timestamp },
      ...(relatedAlertConditions.length ? { $or: relatedAlertConditions } : {})
    }).limit(100)
  ]);

  const correlatedAlertIds = [
    alert._id,
    ...relatedAlerts.map((item) => item._id)
  ];
  const existingIncident = await Incident.findOne({
    alertIds: { $in: correlatedAlertIds }
  });
  if (existingIncident) {
    await Incident.updateOne(
      { _id: existingIncident._id },
      { $addToSet: { alertIds: { $each: correlatedAlertIds } } }
    );
    await Alert.updateMany(
      { _id: { $in: correlatedAlertIds } },
      {
        $set: {
          incidentId: existingIncident._id,
          severity: existingIncident.severity,
          status: "Investigating"
        }
      }
    );
    return existingIncident;
  }

  const detectionStart = performance.now();
  const detection = await analyzeThreat(latest, contextEvents.map((item) => item.toObject()));
  detection.latencyMs = performance.now() - detectionStart;
  if (!detection.isThreat) return null;

  const investigationStart = performance.now();
  const investigation = await investigate(
    alert.toObject(),
    contextEvents.map((item) => item.toObject()),
    relatedAlerts.map((item) => item.toObject())
  );
  investigation.latencyMs = performance.now() - investigationStart;

  const endpoint = alert.endpoint
    ? await Endpoint.findById(alert.endpoint)
    : null;
  const riskStart = performance.now();
  const risk = await analyzeRisk({
    alert: alert.toObject(),
    detection,
    events: contextEvents.map((item) => item.toObject()),
    endpoint
  });
  risk.latencyMs = performance.now() - riskStart;

  const incident = new Incident({
    title: alert.threat,
    severity: risk.severity,
    status: "investigating",
    alertIds: [alert._id, ...relatedAlerts.map((item) => item._id)],
    assets: [...new Set(contextEvents.map((item) => item.host).filter(Boolean))],
    summary: investigation.summary,
    riskScore: risk.score,
    riskFactors: risk.factors,
    openedAt: new Date()
  });
  await incident.save();

  const timelineDocs = await TimelineEntry.insertMany(
    investigation.timeline.map((item) => ({
      incidentId: incident._id,
      type: item.type,
      description: item.description,
      timestamp: item.timestamp,
      metadata: item.metadata
    }))
  );
  const evidenceDocs = await Evidence.insertMany(
    investigation.evidence.map((item) => ({
      incidentId: incident._id,
      type: item.type,
      title: item.title,
      description: item.description,
      data: item.data
    }))
  );
  incident.timeline = timelineDocs.map((item) => item._id);
  await incident.save();

  const responseStart = performance.now();
  const response = await recommendResponse({
    alert: alert.toObject(),
    detection
  });
  response.latencyMs = performance.now() - responseStart;
  await Recommendation.insertMany(
    response.recommendations.map((item) => ({
      incidentId: incident._id,
      action: item.action,
      target: item.target,
      rationale: item.rationale,
      confidence: item.confidence,
      status: "pending",
      executed: false,
      simulated: true
    }))
  );

  alert.incidentId = incident._id;
  alert.severity = risk.severity;
  alert.status = "Investigating";
  await alert.save();
  await Alert.updateMany(
    { _id: { $in: relatedAlerts.map((item) => item._id) } },
    {
      $set: {
        incidentId: incident._id,
        severity: risk.severity,
        status: "Investigating"
      }
    }
  );

  await Promise.all([
    storeRun({
      agent: "detection",
      alert,
      incident,
      input: { event: latest, contextCount: contextEvents.length },
      result: detection
    }),
    storeRun({
      agent: "investigation",
      alert,
      incident,
      input: { alertId, eventIds },
      result: investigation
    }),
    storeRun({
      agent: "risk_analysis",
      alert,
      incident,
      input: { detection, factors: risk.factors },
      result: risk
    }),
    storeRun({
      agent: "response",
      alert,
      incident,
      input: { alertId, threat: alert.threat },
      result: response
    })
  ]);

  logger.info(
    { alertId: alert.id, incidentId: incident.id, evidence: evidenceDocs.length },
    "Agent pipeline completed"
  );
  return incident;
}

export function enqueueAlert(alertId) {
  const key = String(alertId);
  if (inFlight.has(key)) return inFlight.get(key);
  const task = queue.add(async () => {
    const alert = await Alert.findById(key).select("ip host user");
    if (!alert) return runPipeline(key);
    const releaseLocks = await acquireIdentityLocks(alert);
    try {
      return await runPipeline(key);
    } finally {
      releaseLocks();
    }
  });
  inFlight.set(key, task);
  task
    .catch((error) => {
      logger.error({ err: error, alertId: key }, "Agent pipeline failed");
    })
    .finally(() => inFlight.delete(key));
  return task;
}

export const pipelineStatus = () => ({
  queued: queue.size,
  running: queue.pending
});
