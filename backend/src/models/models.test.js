import { afterEach, describe, expect, it, vi } from "vitest";
import {
  AgentRun,
  Alert,
  AuditLog,
  BlockedIp,
  Endpoint,
  Event,
  Evidence,
  Incident,
  Recommendation,
  Report,
  Scan,
  TimelineEntry,
  User,
  Vulnerability
} from "./index.js";
import Counter from "./counter.model.js";

afterEach(() => {
  vi.restoreAllMocks();
});

describe("collection models", () => {
  it("use the configured collection names", () => {
    const models = [
      User,
      Event,
      Alert,
      Incident,
      Evidence,
      TimelineEntry,
      Recommendation,
      AgentRun,
      Endpoint,
      Scan,
      Vulnerability,
      BlockedIp,
      AuditLog,
      Report
    ];

    expect(models.map((model) => model.collection.collectionName)).toEqual([
      "users",
      "events",
      "alerts",
      "incidents",
      "evidence",
      "timeline_entries",
      "recommendations",
      "agent_runs",
      "endpoints",
      "scans",
      "vulnerabilities",
      "blocked_ips",
      "audit_logs",
      "reports"
    ]);
  });

  it("normalizes user email and applies the viewer/pending defaults", () => {
    const user = new User({
      name: "Test User",
      email: "ANALYST@EXAMPLE.COM",
      passwordHash: "hash"
    });

    expect(user.email).toBe("analyst@example.com");
    expect(user.role).toBe("viewer");
    expect(user.status).toBe("pending");
    expect(User.schema.path("email").options.unique).toBe(true);
  });

  it("indexes normalized event search fields", () => {
    const indexedFields = Event.schema
      .indexes()
      .flatMap(([fields]) => Object.keys(fields));

    expect(indexedFields).toEqual(
      expect.arrayContaining(["timestamp", "srcIp", "host", "user", "source"])
    );
  });

  it("allocates ALT-style ids using the atomic counter update", async () => {
    const counterUpdate = vi
      .spyOn(Counter, "findOneAndUpdate")
      .mockResolvedValue({ value: 7 });
    const alert = new Alert({ threat: "Brute Force Attack", severity: "High" });

    await alert.validate();

    expect(alert.id).toBe("ALT-007");
    expect(counterUpdate).toHaveBeenCalledWith(
      { _id: "alert" },
      { $inc: { value: 1 } },
      { upsert: true, new: true }
    );
  });

  it("allocates INC-style ids using the atomic counter update", async () => {
    const counterUpdate = vi
      .spyOn(Counter, "findOneAndUpdate")
      .mockResolvedValue({ value: 12 });
    const incident = new Incident({ title: "Test incident", severity: "Low" });

    await incident.validate();

    expect(incident.id).toBe("INC-012");
    expect(counterUpdate).toHaveBeenCalledWith(
      { _id: "incident" },
      { $inc: { value: 1 } },
      { upsert: true, new: true }
    );
  });

  it("rejects recommendations that are not simulated", async () => {
    const recommendation = new Recommendation({
      incidentId: "507f1f77bcf86cd799439011",
      action: "monitor",
      target: "host-01",
      rationale: "Observe further activity",
      confidence: 0.8,
      simulated: false
    });

    await expect(recommendation.validate()).rejects.toHaveProperty(
      "errors.simulated"
    );
  });
});
