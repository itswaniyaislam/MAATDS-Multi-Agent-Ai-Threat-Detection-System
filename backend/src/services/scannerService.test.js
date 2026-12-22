import mongoose from "mongoose";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { MongoMemoryServer } from "mongodb-memory-server";
import { env } from "../config/env.js";
import { Alert, Scan, Vulnerability } from "../models/index.js";
import { isAllowedTarget, scanTarget } from "./scannerService.js";

let mongo;
let previousScannerMode;

beforeAll(async () => {
  previousScannerMode = env.SCANNER_MODE;
  env.SCANNER_MODE = "mock";
  mongo = await MongoMemoryServer.create();
  await mongoose.connect(mongo.getUri());
  await Promise.all([Alert.init(), Scan.init(), Vulnerability.init()]);
});

afterEach(async () => {
  await Promise.all(
    Object.values(mongoose.models).map((model) => model.deleteMany({}))
  );
});

afterAll(async () => {
  env.SCANNER_MODE = previousScannerMode;
  await mongoose.disconnect();
  await mongo.stop();
});

describe("allowlisted vulnerability scanner", () => {
  it("rejects command-like targets before any scan is created", async () => {
    const target = "10.0.0.1; rm -rf /";
    expect(isAllowedTarget(target)).toBe(false);
    await expect(scanTarget(target)).rejects.toMatchObject({
      statusCode: 403,
      code: "SCAN_TARGET_NOT_ALLOWED"
    });
    expect(await Scan.countDocuments()).toBe(0);
  });

  it("uses mock findings and creates scanner alerts only for critical/high items", async () => {
    const target = "10.20.30.40";
    env.SCAN_ALLOWLIST.push(target);
    try {
      const { scan, vulnerabilities } = await scanTarget(target);
      expect(scan.status).toBe("completed");
      expect(vulnerabilities).toHaveLength(3);
      expect(await Alert.countDocuments({ source: "scanner" })).toBe(2);
    } finally {
      env.SCAN_ALLOWLIST.splice(env.SCAN_ALLOWLIST.indexOf(target), 1);
    }
  });
});
