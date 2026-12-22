import { describe, expect, it } from "vitest";
import {
  normalizeCloudTrail,
  normalizeSyslogLine,
  normalizeWazuhAlert
} from "./normalize.js";

describe("ingestion normalizers", () => {
  it("normalizes Wazuh alert documents into the normalized event shape", () => {
    const event = normalizeWazuhAlert({
      timestamp: "2026-12-18T10:00:00Z",
      agent: { id: "001", name: "linux-01" },
      rule: { id: "5710", level: 10, description: "SSH failed", groups: ["sshd"] },
      data: { srcip: "198.51.100.10", srcuser: "root" },
      full_log: "Failed password for root"
    });

    expect(event).toMatchObject({
      source: "wazuh",
      category: "auth",
      outcome: "failure",
      severity: 10,
      srcIp: "198.51.100.10",
      host: "linux-01"
    });
  });

  it("parses RFC3164/RFC5424-style SSH and firewall records", () => {
    const ssh = normalizeSyslogLine(
      "<34>Dec 18 10:00:00 linux-01 sshd[123]: Failed password for root from 198.51.100.20 port 2222 ssh2"
    );
    const firewall = normalizeSyslogLine(
      "<134>1 2026-12-18T10:00:00Z edge fw - - - DENY SRC=198.51.100.21 DPT=443"
    );

    expect(ssh).toMatchObject({
      category: "auth",
      action: "ssh_login",
      outcome: "failure",
      srcIp: "198.51.100.20",
      port: 2222,
      user: "root"
    });
    expect(firewall).toMatchObject({
      category: "network",
      srcIp: "198.51.100.21",
      port: 443
    });
  });

  it("marks failed and high-risk CloudTrail actions", () => {
    const failed = normalizeCloudTrail({
      eventName: "ConsoleLogin",
      eventTime: "2026-12-18T10:00:00Z",
      sourceIPAddress: "203.0.113.8",
      errorCode: "Failed authentication",
      userIdentity: { type: "Root" }
    });
    const keyCreated = normalizeCloudTrail({
      eventName: "CreateAccessKey",
      eventTime: "2026-12-18T10:00:00Z",
      sourceIPAddress: "203.0.113.9",
      userIdentity: { userName: "operator" }
    });

    expect(failed.outcome).toBe("failure");
    expect(keyCreated.severity).toBe(12);
    expect(keyCreated.action).toBe("CreateAccessKey");
  });

  it("rejects malformed Wazuh input", () => {
    expect(() => normalizeWazuhAlert("not an alert")).toThrow();
  });
});
