import { Alert, Endpoint } from "../models/index.js";
import { evaluateThreat } from "../../../agents/detection_agent/index.js";
import { createHash } from "node:crypto";

export async function createFromEvent(event) {
  const relatedConditions = [
    ...(event.srcIp ? [{ srcIp: event.srcIp }] : []),
    ...(event.host ? [{ host: event.host }] : []),
    ...(event.user ? [{ user: event.user }] : [])
  ];
  const relatedEvents = await event.constructor
    .find({
      timestamp: { $gte: new Date(event.timestamp.getTime() - 30 * 60 * 1000) },
      ...(relatedConditions.length ? { $or: relatedConditions } : {})
    })
    .sort({ timestamp: 1 })
    .limit(100);

  const detection = evaluateThreat(event.toObject(), relatedEvents.map((item) => item.toObject()));
  if (!detection.isThreat) return null;

  const endpoint = event.host
    ? await Endpoint.findOne({ $or: [{ host: event.host }, { name: event.host }] })
    : null;
  const identity = event.srcIp || event.host || event.user || "unknown";
  const timeBucket = Math.floor(Date.now() / (30 * 60 * 1000));
  const dedupeKey = createHash("sha256")
    .update(`${detection.threatType}:${identity}:${timeBucket}`)
    .digest("hex");
  const existingAlert = await Alert.findOne({
    dedupeKey,
    status: { $ne: "Resolved" }
  });
  if (existingAlert) {
    if (!existingAlert.eventIds.some((id) => id.equals(event._id))) {
      existingAlert.eventIds.push(event._id);
      await existingAlert.save();
    }
    return existingAlert;
  }

  let alert;
  try {
    alert = await Alert.create({
      threat: detection.threatType,
      ip: event.srcIp,
      host: event.host,
      user: event.user,
      time: event.timestamp,
      eventIds: [event._id],
      endpoint: endpoint?._id,
      severity: "High",
      status: "Open",
      ruleId: event.rule?.id,
      mitreTechnique: detection.mitreTechnique,
      source: event.source,
      dedupeKey
    });
  } catch (error) {
    if (error.code !== 11000) throw error;
    alert = await Alert.findOne({ dedupeKey });
    if (!alert) throw error;
    if (!alert.eventIds.some((id) => id.equals(event._id))) {
      alert.eventIds.push(event._id);
      await alert.save();
    }
    return alert;
  }

  const { enqueueAlert } = await import("../../../agents/orchestrator.js");
  await enqueueAlert(String(alert._id));
  return alert;
}
