import { randomUUID } from "node:crypto";

const now = Date.now();

function event(
  offsetMs,
  { category, action, outcome, severity, srcIp, host, user, message, port, raw = {} }
) {
  return {
    eventId: `sim-${randomUUID()}`,
    timestamp: new Date(now + offsetMs),
    source: "simulator",
    category,
    action,
    outcome,
    severity,
    srcIp,
    dstIp: "10.0.0.20",
    port,
    host,
    agentId: "001",
    user,
    message,
    rule: {
      id: action || "simulator",
      description: message,
      level: severity,
      groups: [category, "simulator"]
    },
    tags: ["simulator"],
    raw
  };
}

export const scenarios = {
  brute_force_ssh: {
    name: "Brute Force Attack",
    description: "Repeated SSH password failures from one external address.",
    build: () =>
      Array.from({ length: 7 }, (_, index) =>
        event(index * 10_000, {
          category: "auth",
          action: "ssh_login",
          outcome: "failure",
          severity: 10,
          srcIp: "198.51.100.45",
          host: "linux-server-01",
          user: "root",
          message: `Failed password for root from 198.51.100.45 port ${42000 + index}`
        })
      )
  },
  sql_injection: {
    name: "SQL Injection",
    description: "A web request contains a SQL injection probe.",
    build: () => [
      event(0, {
        category: "web",
        action: "http_request",
        outcome: "unknown",
        severity: 11,
        srcIp: "203.0.113.15",
        host: "web-server-01",
        message: "GET /search?q=' OR 1=1 --",
        raw: { url: "/search?q=' OR 1=1 --" }
      })
    ]
  },
  port_scan: {
    name: "Port Scanning",
    description: "One source probes many destination ports in a short interval.",
    build: () =>
      Array.from({ length: 18 }, (_, index) =>
        event(index * 2_000, {
          category: "network",
          action: "connection_attempt",
          outcome: "failure",
          severity: 6,
          srcIp: "203.0.113.55",
          host: "linux-server-01",
          message: `Firewall denied connection to port ${20 + index}`,
          port: 20 + index
        })
      )
  },
  suspicious_login: {
    name: "Suspicious Login",
    description: "A successful login appears from an unfamiliar location.",
    build: () => [
      event(0, {
        category: "auth",
        action: "login",
        outcome: "success",
        severity: 8,
        srcIp: "203.0.113.77",
        host: "windows-endpoint-01",
        user: "analyst",
        message: "Successful login from an unfamiliar network",
        raw: { geo: { lat: 51.5072, lon: -0.1276 }, geoLabel: "London" }
      })
    ]
  },
  xss_attempt: {
    name: "XSS Attempt",
    description: "A web request contains a script injection probe.",
    build: () => [
      event(0, {
        category: "web",
        action: "http_request",
        outcome: "unknown",
        severity: 9,
        srcIp: "203.0.113.88",
        host: "web-server-01",
        message: "GET /comment?body=%3Cscript%3Ealert(1)%3C/script%3E",
        raw: { url: "/comment", payload: "<script>alert(1)</script>" }
      })
    ]
  },
  aws_root_login: {
    name: "Suspicious Login",
    description: "Successful root account console access in CloudTrail.",
    build: () => [
      event(0, {
        category: "cloud",
        action: "ConsoleLogin",
        outcome: "success",
        severity: 12,
        srcIp: "203.0.113.101",
        host: "123456789012",
        user: "root",
        message: "AWS root account ConsoleLogin succeeded",
        raw: {
          userIdentity: { type: "Root", arn: "arn:aws:iam::123456789012:root" }
        }
      })
    ]
  },
  aws_access_key_created: {
    name: "Suspicious Login",
    description: "A CloudTrail CreateAccessKey action was observed.",
    build: () => [
      event(0, {
        category: "cloud",
        action: "CreateAccessKey",
        outcome: "success",
        severity: 12,
        srcIp: "203.0.113.102",
        host: "123456789012",
        user: "security-user",
        message: "AWS CreateAccessKey API action",
        raw: { eventSource: "iam.amazonaws.com" }
      })
    ]
  },
  benign_noise: {
    name: null,
    description: "A few failures followed by a trusted administrator login.",
    build: () => [
      ...Array.from({ length: 3 }, (_, index) =>
        event(index * 10_000, {
          category: "auth",
          action: "ssh_login",
          outcome: "failure",
          severity: 2,
          srcIp: "10.0.0.10",
          host: "linux-server-01",
          user: "admin",
          message: `Failed password for admin from 10.0.0.10 port ${43000 + index}`
        })
      ),
      event(40_000, {
        category: "auth",
        action: "ssh_login",
        outcome: "success",
        severity: 1,
        srcIp: "10.0.0.10",
        host: "linux-server-01",
        user: "admin",
        message: "Accepted password for admin from 10.0.0.10 port 43003"
      })
    ]
  }
};

export function listScenarios() {
  return Object.entries(scenarios).map(([id, scenario]) => ({
    id,
    name: scenario.name,
    description: scenario.description
  }));
}
