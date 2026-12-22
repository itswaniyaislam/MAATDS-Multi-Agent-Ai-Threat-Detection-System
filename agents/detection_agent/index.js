import { env } from "../../backend/src/config/env.js";
import { z } from "zod";
import { complete } from "../llm/complete.js";
import { LLMUnavailable } from "../llm/errors.js";

const sqliPattern =
  /(?:\bunion\b[\s\S]{0,80}\bselect\b|\bselect\b[\s\S]{0,80}\bfrom\b|\bor\b\s+['"]?\d+['"]?\s*=\s*['"]?\d+|;?\s*drop\s+table\b|--\s*$)/i;
const xssPattern =
  /<\s*script\b|javascript\s*:|on(?:error|load|click)\s*=\s*['"]?|<\s*svg\b[^>]*onload/i;
const highRiskCloudActions = new Set([
  "CreateAccessKey",
  "StopLogging",
  "PutBucketPolicy",
  "DeleteTrail",
  "AttachUserPolicy",
  "CreateLoginProfile"
]);

const trustedAdminIps = new Set(env.TRUSTED_ADMIN_IPS);

function isWithinWindow(event, candidate, milliseconds) {
  const timestamp = new Date(event.timestamp).getTime();
  const candidateTimestamp = new Date(candidate.timestamp).getTime();
  return Math.abs(timestamp - candidateTimestamp) <= milliseconds;
}

function haversineKm(left, right) {
  const radians = (value) => (value * Math.PI) / 180;
  const lat1 = Number(left.lat);
  const lon1 = Number(left.lon);
  const lat2 = Number(right.lat);
  const lon2 = Number(right.lon);
  if ([lat1, lon1, lat2, lon2].some((value) => !Number.isFinite(value))) return 0;
  const deltaLat = radians(lat2 - lat1);
  const deltaLon = radians(lon2 - lon1);
  const a =
    Math.sin(deltaLat / 2) ** 2 +
    Math.cos(radians(lat1)) *
      Math.cos(radians(lat2)) *
      Math.sin(deltaLon / 2) ** 2;
  return 6371 * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
}

export function evaluateThreat(event, contextEvents = []) {
  const uniqueEvents = new Map(
    [...contextEvents, event].map((item) => [
      String(item._id || item.eventId || `${item.timestamp}-${item.srcIp}-${item.message}`),
      item
    ])
  );
  const related = [...uniqueEvents.values()]
    .filter((item) => item?.timestamp && isWithinWindow(event, item, 30 * 60 * 1000))
    .sort((left, right) => new Date(left.timestamp) - new Date(right.timestamp));
  const recent = related.filter((item) =>
    isWithinWindow(event, item, 2 * 60 * 1000)
  );
  const sourceEvents = recent.filter(
    (item) => item.srcIp && item.srcIp === event.srcIp
  );
  const failedLogins = sourceEvents.filter(
    (item) => item.category === "auth" && item.outcome === "failure"
  );
  const trustedSource = trustedAdminIps.has(event.srcIp);
  const successAfterFailures =
    event.outcome === "success" && failedLogins.length > 0;
  const falsePositiveLikelihood =
    trustedSource && successAfterFailures
      ? 0.95
      : trustedSource && failedLogins.length <= 4
        ? 0.75
        : 0.05;

  if (
    trustedSource &&
    successAfterFailures &&
    failedLogins.length < 5
  ) {
    return {
      isThreat: false,
      threatType: null,
      confidence: 0.9,
      reasons: ["Trusted administrator IP succeeded after a small number of failures."],
      falsePositiveLikelihood,
      mitreTechnique: null,
      factors: {
        failedLogins: failedLogins.length,
        trustedSource: true,
        successAfterFailures
      }
    };
  }

  const combinedText = `${event.message || ""} ${event.action || ""} ${
    event.raw?.url || event.raw?.request?.url || event.raw?.payload || ""
  }`;
  let threatType = null;
  let mitreTechnique = null;
  let confidence = 0.75;
  const reasons = [];

  if (event.category === "auth" && failedLogins.length >= 5) {
    threatType = "Brute Force Attack";
    mitreTechnique = "T1110";
    confidence = Math.min(0.99, 0.7 + failedLogins.length * 0.03);
    reasons.push(`${failedLogins.length} failed logins from ${event.srcIp} in two minutes.`);
  } else if (event.category === "web" && sqliPattern.test(combinedText)) {
    threatType = "SQL Injection";
    mitreTechnique = "T1190";
    confidence = 0.92;
    reasons.push("Web event contains a SQL injection pattern.");
  } else if (event.category === "web" && xssPattern.test(combinedText)) {
    threatType = "XSS Attempt";
    mitreTechnique = "T1189";
    confidence = 0.9;
    reasons.push("Web event contains a cross-site scripting pattern.");
  } else if (event.category === "network") {
    const distinctPorts = new Set(
      sourceEvents
        .filter((item) => isWithinWindow(event, item, 60 * 1000))
        .map((item) => item.port)
        .filter((port) => Number.isInteger(port))
    );
    if (distinctPorts.size >= 15) {
      threatType = "Port Scanning";
      mitreTechnique = "T1046";
      confidence = 0.9;
      reasons.push(`${distinctPorts.size} destination ports were probed in one minute.`);
    }
  }

  if (!threatType && event.category === "auth" && event.outcome === "success") {
    const geo = event.raw?.geo;
    const priorLocations = related
      .filter((item) => item.user === event.user && item.raw?.geo)
      .map((item) => ({
        location: item.raw.geo,
        timestamp: new Date(item.timestamp).getTime()
      }));
    if (
      geo &&
      priorLocations.some(
        ({ location, timestamp }) =>
          Math.abs(new Date(event.timestamp).getTime() - timestamp) < 60 * 60 * 1000 &&
          haversineKm(geo, location) > 500
      )
    ) {
      threatType = "Suspicious Login";
      mitreTechnique = "T1078";
      confidence = 0.95;
      reasons.push("Login locations are physically impossible within the observed interval.");
    }
    if (!threatType && (event.raw?.suspicious === true || event.severity >= 8)) {
      threatType = "Suspicious Login";
      mitreTechnique = "T1078";
      confidence = 0.82;
      reasons.push("Successful authentication exceeded the configured risk threshold.");
    }
  }

  if (
    !threatType &&
    event.category === "cloud" &&
    (highRiskCloudActions.has(event.action) ||
      (event.action === "ConsoleLogin" &&
        event.outcome === "success" &&
        event.raw?.userIdentity?.type === "Root"))
  ) {
    threatType = "Suspicious Login";
    mitreTechnique = event.action === "CreateAccessKey" ? "T1098" : "T1078";
    confidence = 0.9;
    reasons.push(`High-risk cloud activity detected: ${event.action}.`);
  }

  return {
    isThreat: Boolean(threatType),
    threatType,
    confidence,
    reasons,
    falsePositiveLikelihood,
    mitreTechnique,
    factors: {
      failedLogins: failedLogins.length,
      distinctPorts: new Set(sourceEvents.map((item) => item.port).filter(Boolean)).size,
      trustedSource,
      successAfterFailures
    }
  };
}

const enrichmentSchema = z.object({
  additionalReasons: z.array(z.string().max(200)).max(5).default([])
});

export async function analyzeThreat(event, contextEvents = []) {
  const result = evaluateThreat(event, contextEvents);
  let source = "rules";
  if (result.isThreat) {
    try {
      const enrichment = await complete({
        system:
          "Review this deterministic detection. Add only concise supporting reasons. Return JSON with additionalReasons as an array of strings.",
        prompt: JSON.stringify({ event, deterministicResult: result }),
        schema: enrichmentSchema
      });
      result.reasons = [...result.reasons, ...enrichment.additionalReasons].slice(0, 8);
      source = "llm";
    } catch (error) {
      if (!(error instanceof LLMUnavailable)) throw error;
    }
  }
  return { ...result, host: event.host, user: event.user, source };
}

export default { evaluateThreat, analyzeThreat };
