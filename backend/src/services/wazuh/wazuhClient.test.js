import mongoose from "mongoose";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { MongoMemoryServer } from "mongodb-memory-server";
import { env } from "../../config/env.js";
import { Endpoint } from "../../models/index.js";
import { getAgents, syncAgents } from "./wazuhClient.js";

let mongo;
let previousMode;

beforeAll(async () => {
  previousMode = env.WAZUH_MODE;
  env.WAZUH_MODE = "mock";
  mongo = await MongoMemoryServer.create();
  await mongoose.connect(mongo.getUri());
  await Endpoint.init();
});

afterEach(async () => {
  await Endpoint.deleteMany({});
});

afterAll(async () => {
  env.WAZUH_MODE = previousMode;
  await mongoose.disconnect();
  await mongo.stop();
});

describe("Wazuh mock client", () => {
  it("returns deterministic demo agents without making network calls", async () => {
    const agents = await getAgents();
    expect(agents.map((agent) => agent.name)).toEqual([
      "Windows Endpoint 01",
      "Windows Endpoint 02",
      "Linux Server 01",
      "Linux Server 02"
    ]);
    expect(agents[3].status).toBe("disconnected");
  });

  it("syncs mock agents to the endpoint collection", async () => {
    const agents = await syncAgents();
    const offline = await Endpoint.findOne({ name: "Linux Server 02" });
    expect(agents).toHaveLength(4);
    expect(offline.status).toBe("offline");
  });
});
