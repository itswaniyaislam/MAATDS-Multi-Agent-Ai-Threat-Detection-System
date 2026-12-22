import mongoose from "mongoose";
import bcrypt from "bcryptjs";
import request from "supertest";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { MongoMemoryServer } from "mongodb-memory-server";
import app from "../app.js";
import { Alert, Endpoint, Event, Incident, User } from "../models/index.js";

let mongo;
let token;

beforeAll(async () => {
  mongo = await MongoMemoryServer.create();
  await mongoose.connect(mongo.getUri());
  await Promise.all([
    Alert.init(),
    Endpoint.init(),
    Event.init(),
    Incident.init(),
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

async function login() {
  const password = "analystPass123";
  await User.create({
    name: "Analyst",
    email: "analyst@example.test",
    passwordHash: await bcrypt.hash(password, 4),
    role: "analyst",
    status: "active"
  });
  const response = await request(app)
    .post("/api/auth/login")
    .send({ email: "analyst@example.test", password });
  token = response.body.token;
}

describe("dashboard read APIs", () => {
  it("returns zero-safe summaries and exactly twelve activity buckets", async () => {
    await login();
    const headers = { Authorization: `Bearer ${token}` };
    const summary = await request(app).get("/api/dashboard/summary").set(headers);
    const activity = await request(app)
      .get("/api/dashboard/activity?range=7d")
      .set(headers);
    const severity = await request(app)
      .get("/api/dashboard/severity")
      .set(headers);

    expect(summary.body).toMatchObject({
      totalEvents: 0,
      activeAgents: 0,
      totalAgents: 0,
      openIncidents: 0
    });
    expect(activity.body.buckets).toHaveLength(12);
    expect(activity.body.buckets.every((bucket) => bucket.height >= 0 && bucket.height <= 100)).toBe(true);
    expect(severity.body).toEqual({ critical: 0, high: 0, medium: 0, low: 0 });
  });

  it("returns UI-shaped alerts, endpoints, and benign log events", async () => {
    await login();
    const endpoint = await Endpoint.create({
      name: "Windows Endpoint 01",
      os: "Windows",
      status: "active"
    });
    const event = await Event.create({
      eventId: "evt-benign-1",
      timestamp: new Date(),
      source: "syslog",
      category: "auth",
      outcome: "success",
      severity: 1,
      host: endpoint.name,
      message: "Accepted password for operator"
    });
    await Alert.create({
      threat: "Brute Force Attack",
      ip: "198.51.100.40",
      severity: "Critical",
      status: "Open",
      source: "syslog",
      eventIds: [event._id]
    });
    const headers = { Authorization: `Bearer ${token}` };

    const alerts = await request(app).get("/api/alerts?search=Brute").set(headers);
    const endpoints = await request(app).get("/api/endpoints").set(headers);
    const logs = await request(app).get("/api/logs?q=operator").set(headers);

    expect(alerts.body.items[0]).toMatchObject({
      id: "ALT-001",
      threat: "Brute Force Attack",
      ip: "198.51.100.40",
      time: expect.stringMatching(/^\d{2}:\d{2}:\d{2}$/),
      status: "Open"
    });
    expect(endpoints.body).toEqual([
      { name: "Windows Endpoint 01", os: "Windows", status: "active" }
    ]);
    expect(logs.body.items[0]).toMatchObject({
      message: "Accepted password for operator",
      eventNo: "evt-benign-1"
    });
  });
});
