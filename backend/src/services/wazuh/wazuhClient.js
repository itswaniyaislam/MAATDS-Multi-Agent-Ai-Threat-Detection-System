import http from "node:http";
import https from "node:https";
import { URL } from "node:url";
import { env } from "../../config/env.js";
import { Endpoint } from "../../models/index.js";
import WazuhCursor from "../../models/wazuh-cursor.model.js";
import { logger } from "../../utils/logger.js";
import { saveNormalizedEvent } from "../ingestion/ingestService.js";
import { normalizeWazuhAlert } from "../ingestion/normalize.js";

let managerToken;
let managerTokenExpiresAt = 0;
const mockAgents = [
  { id: "001", name: "Windows Endpoint 01", status: "active", os: "Windows" },
  { id: "002", name: "Windows Endpoint 02", status: "active", os: "Windows" },
  { id: "003", name: "Linux Server 01", status: "active", os: "Linux" },
  { id: "004", name: "Linux Server 02", status: "disconnected", os: "Linux" }
];

function requestJson(urlValue, { method = "GET", headers = {}, body } = {}) {
  const url = new URL(urlValue);
  const transport = url.protocol === "https:" ? https : http;
  return new Promise((resolve, reject) => {
    let settled = false;
    let timeout;
    const finish = (error, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timeout);
      if (error) reject(error);
      else resolve(value);
    };
    const request = transport.request(
      url,
      {
        method,
        headers: {
          accept: "application/json",
          ...(body ? { "content-type": "application/json" } : {}),
          ...headers
        },
        rejectUnauthorized: !env.WAZUH_ALLOW_SELF_SIGNED
      },
      (response) => {
        const chunks = [];
        response.on("data", (chunk) => chunks.push(chunk));
        response.on("error", (error) => finish(error));
        response.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          let payload = text;
          try {
            payload = text ? JSON.parse(text) : {};
          } catch {
            payload = text;
          }
          if (response.statusCode < 200 || response.statusCode >= 300) {
            const error = new Error(
              `Wazuh request failed with status ${response.statusCode}.`
            );
            error.statusCode = response.statusCode;
            return finish(error);
          }
          return finish(null, payload);
        });
      }
    );
    timeout = setTimeout(
      () => request.destroy(new Error("Wazuh request timed out.")),
      env.WAZUH_POLL_TIMEOUT_MS
    );
    request.on("close", () => clearTimeout(timeout));
    request.on("error", (error) => finish(error));
    if (body) request.write(JSON.stringify(body));
    request.end();
  });
}

async function retryRequest(operation) {
  let lastError;
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      return await operation();
    } catch (error) {
      lastError = error;
      if (attempt === 0) {
        await new Promise((resolve) =>
          setTimeout(resolve, 250 * 2 ** attempt)
        );
      }
    }
  }
  throw lastError;
}

async function authenticateManager(force = false) {
  if (!force && managerToken && managerTokenExpiresAt > Date.now()) {
    return managerToken;
  }
  if (!env.WAZUH_API_URL || !env.WAZUH_API_USER || !env.WAZUH_API_PASS) {
    throw new Error("Wazuh manager credentials are not configured.");
  }

  const basic = Buffer.from(`${env.WAZUH_API_USER}:${env.WAZUH_API_PASS}`).toString(
    "base64"
  );
  const response = await retryRequest(() =>
    requestJson(
      `${env.WAZUH_API_URL.replace(/\/$/, "")}/security/user/authenticate?raw=true`,
      { method: "POST", headers: { authorization: `Basic ${basic}` } }
    )
  );
  managerToken =
    typeof response === "string" ? response : response?.data?.token || response?.token;
  if (!managerToken) throw new Error("Wazuh manager returned no authentication token.");
  managerTokenExpiresAt = Date.now() + 10 * 60 * 1000;
  return managerToken;
}

async function managerGet(path, refreshed = false) {
  const token = await authenticateManager(refreshed);
  try {
    return await retryRequest(() =>
      requestJson(`${env.WAZUH_API_URL.replace(/\/$/, "")}${path}`, {
        headers: { authorization: `Bearer ${token}` }
      })
    );
  } catch (error) {
    if (error.statusCode === 401 && !refreshed) {
      managerToken = undefined;
      managerTokenExpiresAt = 0;
      return managerGet(path, true);
    }
    throw error;
  }
}

export async function getAgents() {
  if (env.WAZUH_MODE === "mock") {
    return mockAgents.map((agent) => ({ ...agent }));
  }

  const response = await managerGet("/agents?pretty=true&offset=0&limit=500");
  return (response?.data?.affected_items || []).map((agent) => ({
    id: agent.id,
    name: agent.name,
    status: agent.status,
    os: agent.os?.name || agent.os?.platform || "Unknown",
    ip: agent.ip,
    version: agent.version
  }));
}

export async function syncAgents() {
  const agents = await getAgents();
  for (const agent of agents) {
    await Endpoint.findOneAndUpdate(
      { $or: [{ agentId: agent.id }, { name: agent.name }] },
      {
        $set: {
          name: agent.name,
          host: agent.name.toLowerCase().replaceAll(" ", "-"),
          os: agent.os,
          agentId: agent.id,
          ip: agent.ip,
          status: agent.status === "active" ? "active" : "offline",
          lastSeenAt: agent.status === "active" ? new Date() : null,
          source: "wazuh",
          metadata: { version: agent.version }
        }
      },
      { upsert: true, new: true, runValidators: true, setDefaultsOnInsert: true }
    );
  }
  return agents;
}

async function fetchIndexerAlerts() {
  if (!env.WAZUH_INDEXER_URL) return 0;
  const cursor = await WazuhCursor.findById("alerts");
  const body = {
    size: 250,
    sort: [{ timestamp: "asc" }, { _id: "asc" }],
    query: { range: { timestamp: { gte: "now-30s" } } }
  };
  if (cursor?.searchAfter?.length) body.search_after = cursor.searchAfter;
  const basic = Buffer.from(
    `${env.WAZUH_INDEXER_USER}:${env.WAZUH_INDEXER_PASS}`
  ).toString("base64");
  const response = await retryRequest(() =>
    requestJson(
      `${env.WAZUH_INDEXER_URL.replace(/\/$/, "")}/wazuh-alerts-*/_search`,
      {
        method: "POST",
        headers: { authorization: `Basic ${basic}` },
        body
      }
    )
  );

  const hits = response?.hits?.hits || [];
  for (const hit of hits) {
    await saveNormalizedEvent(normalizeWazuhAlert({ ...hit._source, id: hit._id }));
  }
  if (hits.length) {
    await WazuhCursor.findOneAndUpdate(
      { _id: "alerts" },
      {
        $set: {
          searchAfter: hits[hits.length - 1].sort || [],
          index: hits[hits.length - 1]._index || "wazuh-alerts-*",
          updatedAt: new Date()
        }
      },
      { upsert: true, new: true }
    );
  }
  return hits.length;
}

export async function pollWazuh() {
  const [agents, alerts] = await Promise.all([syncAgents(), fetchIndexerAlerts()]);
  return { agents: agents.length, alerts };
}

export async function pollWazuhSafely() {
  try {
    return await pollWazuh();
  } catch (error) {
    logger.warn({ err: error }, "Wazuh poll failed; the poller will retry next cycle");
    return null;
  }
}

export const wazuhClient = { getAgents, syncAgents, poll: pollWazuh, pollSafely: pollWazuhSafely };
