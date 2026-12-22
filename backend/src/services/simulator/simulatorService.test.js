import mongoose from "mongoose";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { MongoMemoryServer } from "mongodb-memory-server";
import * as models from "../../models/index.js";
import { Endpoint, Event, Incident, Recommendation } from "../../models/index.js";
import { runScenario } from "./simulatorService.js";

let mongo;

beforeAll(async () => {
  mongo = await MongoMemoryServer.create();
  await mongoose.connect(mongo.getUri());
  await Promise.all(Object.values(models).map((model) => model.init()));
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

describe("simulator scenarios and agent pipeline", () => {
  it("creates a high-severity incident and pending block recommendation for brute force", async () => {
    await Endpoint.create({
      name: "Linux Server 01",
      host: "linux-server-01",
      os: "Linux",
      status: "active"
    });

    const result = await runScenario("brute_force_ssh");
    const incident = await Incident.findOne();
    const recommendation = await Recommendation.findOne({ action: "block_ip" });

    expect(result.generatedEvents).toBe(7);
    expect(await Event.countDocuments()).toBe(7);
    expect(incident.severity).toMatch(/Critical|High/);
    expect(recommendation).toMatchObject({
      status: "pending",
      executed: false,
      simulated: true
    });
  });

  it("stores benign false-positive bait without creating an alert or incident", async () => {
    const result = await runScenario("benign_noise");

    expect(result.generatedEvents).toBe(4);
    expect(result.alerts).toHaveLength(0);
    expect(await Incident.countDocuments()).toBe(0);
  });
});
