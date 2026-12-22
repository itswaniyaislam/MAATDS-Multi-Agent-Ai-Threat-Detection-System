import { describe, expect, it } from "vitest";
import { evaluateThreat } from "./index.js";

const authEvent = (index, outcome, srcIp = "198.51.100.40") => ({
  eventId: `auth-${index}`,
  timestamp: new Date(Date.UTC(2026, 11, 18, 10, 0, index * 10)),
  source: "simulator",
  category: "auth",
  action: "ssh_login",
  outcome,
  severity: 5,
  srcIp,
  host: "linux-01",
  user: "root",
  message: `${outcome} login`
});

describe("deterministic detection rules", () => {
  it("detects five failed SSH logins from the same IP in a two-minute window", () => {
    const events = Array.from({ length: 5 }, (_, index) =>
      authEvent(index, "failure")
    );
    const result = evaluateThreat(events.at(-1), events);

    expect(result.isThreat).toBe(true);
    expect(result.threatType).toBe("Brute Force Attack");
    expect(result.mitreTechnique).toBe("T1110");
  });

  it("does not promote a few trusted-IP failures followed by success", () => {
    const events = [
      authEvent(0, "failure", "10.0.0.10"),
      authEvent(1, "failure", "10.0.0.10"),
      authEvent(2, "failure", "10.0.0.10"),
      authEvent(3, "success", "10.0.0.10")
    ];
    const result = evaluateThreat(events.at(-1), events);

    expect(result.isThreat).toBe(false);
    expect(result.falsePositiveLikelihood).toBeGreaterThan(0.9);
  });

  it("identifies SQL injection, XSS, and high-risk AWS actions", () => {
    const sql = {
      ...authEvent(0, "unknown"),
      category: "web",
      message: "' OR 1=1 --"
    };
    const xss = { ...sql, message: "GET /?q=<script>alert(1)</script>" };
    const cloud = {
      ...sql,
      category: "cloud",
      action: "StopLogging",
      raw: {}
    };

    expect(evaluateThreat(sql).threatType).toBe("SQL Injection");
    expect(evaluateThreat(xss).threatType).toBe("XSS Attempt");
    expect(evaluateThreat(cloud).isThreat).toBe(true);
  });

  it("recognizes a scan across fifteen distinct ports", () => {
    const events = Array.from({ length: 15 }, (_, index) => ({
      ...authEvent(index, "failure"),
      category: "network",
      port: 20 + index
    }));

    expect(evaluateThreat(events.at(-1), events).threatType).toBe("Port Scanning");
  });
});
