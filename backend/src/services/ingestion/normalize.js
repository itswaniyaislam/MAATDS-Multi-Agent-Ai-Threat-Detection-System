import { randomUUID } from "node:crypto";
import { z } from "zod";

export const normalizedEventSchema = z.object({
  eventId: z.string().min(1),
  timestamp: z.coerce.date(),
  source: z.enum(["wazuh", "syslog", "cloudtrail", "simulator"]),
  category: z.enum(["auth", "network", "web", "system", "cloud"]),
  action: z.string().optional(),
  outcome: z.enum(["success", "failure", "unknown"]).default("unknown"),
  severity: z.coerce.number().int().min(0).max(15),
  srcIp: z.string().optional(),
  dstIp: z.string().optional(),
  port: z.coerce.number().int().min(0).max(65535).optional(),
  host: z.string().optional(),
  agentId: z.string().optional(),
  user: z.string().optional(),
  message: z.string().optional(),
  rule: z
    .object({
      id: z.string().optional(),
      description: z.string().optional(),
      level: z.coerce.number().min(0).max(15).optional(),
      groups: z.array(z.string()).default([])
    })
    .default({ groups: [] }),
  tags: z.array(z.string()).default([]),
  raw: z.unknown().optional()
});

const ipv4Pattern = /\b(?:\d{1,3}\.){3}\d{1,3}\b/;

function firstIp(value = "") {
  return value.match(ipv4Pattern)?.[0];
}

function categoryFromText(text = "") {
  if (/sql|xss|http|web|request|uri/i.test(text)) return "web";
  if (/port|firewall|network|connection|dpt=|src=|deny|drop/i.test(text)) {
    return "network";
  }
  if (/login|auth|ssh|password|user/i.test(text)) return "auth";
  if (/cloudtrail|aws|iam|s3|consolelogin/i.test(text)) return "cloud";
  return "system";
}

function outcomeFromText(text = "") {
  if (/fail|denied|invalid|blocked|unauthorized/i.test(text)) return "failure";
  if (/accepted|success|authenticated|allowed/i.test(text)) return "success";
  return "unknown";
}

function baseEvent(source, raw, values = {}) {
  const message = values.message ?? "";
  return normalizedEventSchema.parse({
    eventId: values.eventId || randomUUID(),
    timestamp: values.timestamp || new Date(),
    source,
    category: values.category || categoryFromText(message),
    action: values.action,
    outcome: values.outcome || outcomeFromText(message),
    severity: values.severity ?? 0,
    srcIp: values.srcIp,
    dstIp: values.dstIp,
    port: values.port,
    host: values.host,
    agentId: values.agentId,
    user: values.user,
    message,
    rule: values.rule || { groups: [] },
    tags: values.tags || [],
    raw
  });
}

export function normalizeWazuhAlert(alert) {
  z.record(z.string(), z.unknown()).parse(alert);
  if (alert?.eventId && alert?.source === "wazuh") {
    return normalizedEventSchema.parse(alert);
  }

  const rule = alert?.rule || alert?.data?.rule || {};
  const location = alert?.location || {};
  const message =
    alert?.full_log ||
    alert?.message ||
    alert?.data?.message ||
    alert?.description ||
    "";
  return baseEvent("wazuh", alert, {
    eventId: alert?.id || alert?.event_id,
    timestamp: alert?.timestamp || alert?.["@timestamp"],
    category: categoryFromText(
      `${(rule.groups || []).join(" ")} ${message} ${rule.description || ""}`
    ),
    action: alert?.data?.action || rule.description,
    severity: Number(rule.level ?? alert?.severity ?? 0),
    srcIp: alert?.data?.srcip || alert?.srcIp || firstIp(message),
    dstIp: alert?.data?.dstip || alert?.dstIp,
    port: Number(alert?.data?.dstport || alert?.port) || undefined,
    host:
      alert?.agent?.name ||
      alert?.agent?.hostname ||
      alert?.host ||
      location?.name,
    agentId: alert?.agent?.id,
    user: alert?.data?.srcuser || alert?.user,
    message,
    rule: {
      id: String(rule.id ?? ""),
      description: rule.description,
      level: Number(rule.level ?? 0),
      groups: Array.isArray(rule.groups) ? rule.groups.map(String) : []
    },
    tags: alert?.tags || []
  });
}

function parseSyslogHeader(line) {
  const rfc5424 = line.match(/^<(\d{1,3})>\d\s+\S+\s+\S+\s+(\S+)\s+\S+\s+\S+\s*(.*)$/);
  if (rfc5424) return { priority: Number(rfc5424[1]), host: rfc5424[2], message: rfc5424[3] };

  const rfc3164 = line.match(/^<(\d{1,3})>(?:[A-Z][a-z]{2}\s+\d{1,2}\s+[\d:]+\s+)?(\S+)\s+(.*)$/);
  if (rfc3164) return { priority: Number(rfc3164[1]), host: rfc3164[2], message: rfc3164[3] };

  return { priority: 13, host: undefined, message: line };
}

export function normalizeSyslogLine(line, options = {}) {
  const parsed = parseSyslogHeader(String(line).trim());
  const message = parsed.message || String(line);
  const failedSsh = message.match(
    /Failed password for (?:invalid user )?(\S+) from ([\d.]+) port (\d+)/i
  );
  const acceptedSsh = message.match(
    /Accepted \S+ for (\S+) from ([\d.]+) port (\d+)/i
  );
  const firewallPort = message.match(/(?:DPT=|dpt=|port\s+)(\d{1,5})/i);
  const severity = failedSsh ? 5 : acceptedSsh ? 1 : Math.max(0, 7 - (parsed.priority % 8));

  return baseEvent(options.source || "syslog", line, {
    timestamp: options.timestamp || new Date(),
    category: failedSsh || acceptedSsh ? "auth" : categoryFromText(message),
    action: failedSsh ? "ssh_login" : acceptedSsh ? "ssh_login" : undefined,
    outcome: failedSsh ? "failure" : acceptedSsh ? "success" : outcomeFromText(message),
    severity,
    srcIp: failedSsh?.[2] || acceptedSsh?.[2] || firstIp(message),
    port: Number(failedSsh?.[3] || acceptedSsh?.[3] || firewallPort?.[1]) || undefined,
    host: options.host || parsed.host,
    user: failedSsh?.[1] || acceptedSsh?.[1],
    message,
    rule: {
      id: failedSsh ? "sshd_failed_password" : acceptedSsh ? "sshd_accepted_password" : "",
      description: message.slice(0, 200),
      level: severity,
      groups: failedSsh || acceptedSsh ? ["authentication", "sshd"] : ["syslog"]
    }
  });
}

export function normalizeCloudTrail(record) {
  z.record(z.string(), z.unknown()).parse(record);
  const detail = record?.detail || record;
  const eventName = detail?.eventName || detail?.event_name || "Unknown";
  const userIdentity = detail?.userIdentity || {};
  const user =
    userIdentity.userName ||
    userIdentity.arn ||
    userIdentity.principalId ||
    detail?.user;
  const srcIp = detail?.sourceIPAddress || detail?.sourceIp;
  const failed = Boolean(detail?.errorCode || detail?.errorMessage);
  const actionRisk = /CreateAccessKey|StopLogging|PutBucketPolicy|DeleteTrail/i.test(
    eventName
  );

  return baseEvent("cloudtrail", record, {
    eventId: detail?.eventID || detail?.eventId,
    timestamp: detail?.eventTime || detail?.timestamp,
    category: "cloud",
    action: eventName,
    outcome: failed ? "failure" : "success",
    severity: failed ? 8 : actionRisk ? 12 : 2,
    srcIp,
    user: user ? String(user) : undefined,
    host: detail?.recipientAccountId,
    message: `${eventName}${failed ? `: ${detail.errorCode || detail.errorMessage}` : ""}`,
    rule: {
      id: eventName,
      description: detail?.eventSource || "AWS CloudTrail event",
      level: failed ? 8 : actionRisk ? 12 : 2,
      groups: ["cloudtrail", eventName.toLowerCase()]
    },
    tags: detail?.userIdentity?.type === "Root" ? ["root"] : []
  });
}

export function normalizeCloudTrailInput(input) {
  const records = Array.isArray(input?.Records)
    ? input.Records
    : Array.isArray(input)
      ? input
      : [input];
  return records.map(normalizeCloudTrail);
}
