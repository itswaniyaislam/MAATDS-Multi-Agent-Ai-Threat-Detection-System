import mongoose from "mongoose";
import bcrypt from "bcryptjs";
import { beforeAll, afterAll, afterEach, describe, expect, it } from "vitest";
import request from "supertest";
import { MongoMemoryServer } from "mongodb-memory-server";
import app from "../app.js";
import { AuditLog, User } from "../models/index.js";

let mongo;

beforeAll(async () => {
  mongo = await MongoMemoryServer.create();
  await mongoose.connect(mongo.getUri());
  await Promise.all([User.init(), AuditLog.init()]);
});

afterEach(async () => {
  await Promise.all([User.deleteMany({}), AuditLog.deleteMany({})]);
});

afterAll(async () => {
  await mongoose.disconnect();
  await mongo.stop();
});

describe("authentication and user administration", () => {
  it("registers viewers pending approval and does not reveal account existence", async () => {
    const body = {
      name: "Pending User",
      email: "pending@example.test",
      password: "passWord123"
    };

    const first = await request(app).post("/api/auth/register").send(body);
    const duplicate = await request(app).post("/api/auth/register").send(body);

    expect(first.status).toBe(202);
    expect(duplicate.status).toBe(202);
    expect(duplicate.body).toEqual(first.body);

    const user = await User.findOne({ email: body.email }).select("+passwordHash");
    expect(user.role).toBe("viewer");
    expect(user.status).toBe("pending");
    expect(user.passwordHash).not.toBe(body.password);
    expect(first.body.passwordHash).toBeUndefined();
  });

  it("blocks pending logins and authenticates an approved user", async () => {
    const password = "strongPass123";
    const user = await User.create({
      name: "Approved User",
      email: "approved@example.test",
      passwordHash: await bcrypt.hash(password, 4),
      role: "analyst",
      status: "pending"
    });

    const pending = await request(app)
      .post("/api/auth/login")
      .send({ email: user.email, password });
    expect(pending.status).toBe(403);
    expect(pending.body.error.message).toBe("Account awaiting admin approval");

    user.status = "active";
    await user.save();
    const login = await request(app)
      .post("/api/auth/login")
      .send({ email: user.email, password });
    expect(login.status).toBe(200);
    expect(login.body.user.passwordHash).toBeUndefined();

    const me = await request(app)
      .get("/api/auth/me")
      .set("Authorization", `Bearer ${login.body.token}`);
    expect(me.status).toBe(200);
    expect(me.body.user.email).toBe(user.email);
    expect(await AuditLog.countDocuments({ action: "login" })).toBe(1);
  });

  it("lets admins approve users but prevents self-demotion or disablement", async () => {
    const adminPassword = "adminPass123";
    const admin = await User.create({
      name: "Admin",
      email: "admin@example.test",
      passwordHash: await bcrypt.hash(adminPassword, 4),
      role: "admin",
      status: "active"
    });
    const pendingUser = await User.create({
      name: "Pending",
      email: "pending2@example.test",
      passwordHash: await bcrypt.hash("pendingPass123", 4),
      role: "viewer",
      status: "pending"
    });
    const login = await request(app)
      .post("/api/auth/login")
      .send({ email: admin.email, password: adminPassword });
    const auth = { Authorization: `Bearer ${login.body.token}` };

    const users = await request(app).get("/api/users").set(auth);
    expect(users.status).toBe(200);
    expect(users.body.items.every((item) => !("passwordHash" in item))).toBe(true);

    const selfChange = await request(app)
      .patch(`/api/users/${admin.id}`)
      .set(auth)
      .send({ status: "disabled" });
    expect(selfChange.status).toBe(400);

    const approval = await request(app)
      .patch(`/api/users/${pendingUser.id}`)
      .set(auth)
      .send({ status: "active" });
    expect(approval.status).toBe(200);
    expect(approval.body.user.status).toBe("active");
    expect(await AuditLog.countDocuments({ action: "approve_user" })).toBe(1);
  });

  it("rejects passwords that do not contain a letter and a number", async () => {
    const response = await request(app)
      .post("/api/auth/register")
      .send({
        name: "Weak",
        email: "weak@example.test",
        password: "allletters"
      });

    expect(response.status).toBe(400);
    expect(response.body.error.code).toBe("VALIDATION_ERROR");
  });
});
