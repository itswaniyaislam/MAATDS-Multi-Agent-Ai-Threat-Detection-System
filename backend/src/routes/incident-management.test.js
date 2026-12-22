import mongoose from "mongoose";
import bcrypt from "bcryptjs";
import request from "supertest";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { MongoMemoryServer } from "mongodb-memory-server";
import app from "../app.js";
import {
  Alert,
  AuditLog,
  BlockedIp,
  Incident,
  Recommendation,
  TimelineEntry,
  User
} from "../models/index.js";

let mongo;

async function login(email, password) {
  const response = await request(app)
    .post("/api/auth/login")
    .send({ email, password });
  return response.body.token;
}

beforeAll(async () => {
  mongo = await MongoMemoryServer.create();
  await mongoose.connect(mongo.getUri());
  await Promise.all([
    Alert.init(),
    AuditLog.init(),
    BlockedIp.init(),
    Incident.init(),
    Recommendation.init(),
    TimelineEntry.init(),
    User.init()
  ]);
});

afterEach(async () => {
  await Promise.all(
    Object.values(mongoose.models).map((model) => model.deleteMany({}))
  );
});

afterAll(async () => {
  await mongoose.disconnect();
  await mongo.stop();
});

describe("incident state machine and recommendation approvals", () => {
  it("rejects skipped states and maps valid transitions to alert UI status", async () => {
    const password = "analystPass123";
    const analyst = await User.create({
      name: "Analyst",
      email: "analyst@example.test",
      passwordHash: await bcrypt.hash(password, 4),
      role: "analyst",
      status: "active"
    });
    const incident = await Incident.create({
      title: "Test incident",
      severity: "High",
      status: "open"
    });
    const alert = await Alert.create({
      threat: "Brute Force Attack",
      severity: "High",
      incidentId: incident._id,
      source: "simulator"
    });
    incident.alertIds = [alert._id];
    await incident.save();
    const token = await login(analyst.email, password);

    const invalid = await request(app)
      .patch(`/api/incidents/${incident.id}/status`)
      .set("Authorization", `Bearer ${token}`)
      .send({ status: "closed" });
    expect(invalid.status).toBe(409);

    const valid = await request(app)
      .patch(`/api/incidents/${incident.id}/status`)
      .set("Authorization", `Bearer ${token}`)
      .send({ status: "investigating" });
    expect(valid.status).toBe(200);
    expect((await Alert.findById(alert._id)).status).toBe("Investigating");
    expect(await TimelineEntry.countDocuments({ incidentId: incident._id })).toBe(1);
    expect(await AuditLog.countDocuments({ action: "incident_status_change" })).toBe(1);
  });

  it("approves a block recommendation using only a simulated local record", async () => {
    const password = "analystPass123";
    const analyst = await User.create({
      name: "Analyst",
      email: "analyst@example.test",
      passwordHash: await bcrypt.hash(password, 4),
      role: "analyst",
      status: "active"
    });
    const incident = await Incident.create({
      title: "Brute force",
      severity: "High"
    });
    const recommendation = await Recommendation.create({
      incidentId: incident._id,
      action: "block_ip",
      target: "198.51.100.40",
      rationale: "Repeated authentication failures.",
      confidence: 0.9
    });
    const token = await login(analyst.email, password);

    const response = await request(app)
      .patch(`/api/recommendations/${recommendation.id}`)
      .set("Authorization", `Bearer ${token}`)
      .send({ decision: "approved", comment: "Approved for simulation." });

    expect(response.status).toBe(200);
    expect(response.body.recommendation).toMatchObject({
      status: "approved",
      executed: true,
      simulated: true
    });
    expect(await BlockedIp.findOne({ ip: "198.51.100.40" })).toMatchObject({
      simulated: true
    });
    expect(await AuditLog.countDocuments({ action: "recommendation_approved" })).toBe(1);
  });

  it("keeps viewer accounts read-only", async () => {
    const password = "viewerPass123";
    const viewer = await User.create({
      name: "Viewer",
      email: "viewer@example.test",
      passwordHash: await bcrypt.hash(password, 4),
      role: "viewer",
      status: "active"
    });
    const incident = await Incident.create({
      title: "Read-only case",
      severity: "Low"
    });
    const token = await login(viewer.email, password);

    const response = await request(app)
      .patch(`/api/incidents/${incident.id}/status`)
      .set("Authorization", `Bearer ${token}`)
      .send({ status: "investigating" });
    expect(response.status).toBe(403);
  });
});
