import bcrypt from "bcryptjs";
import { z } from "zod";
import { connectDatabase, disconnectDatabase } from "../config/database.js";
import { env } from "../config/env.js";
import { Endpoint, User } from "../models/index.js";
import { logger } from "../utils/logger.js";

const seedConfigSchema = z.object({
  admin: z.object({ email: z.string().email(), password: z.string().min(12) }),
  analyst: z.object({
    email: z.string().email(),
    password: z.string().min(12)
  }),
  viewer: z.object({ email: z.string().email(), password: z.string().min(12) })
});

const endpoints = [
  {
    name: "Windows Endpoint 01",
    host: "windows-endpoint-01",
    os: "Windows",
    status: "active",
    lastSeenAt: new Date()
  },
  {
    name: "Windows Endpoint 02",
    host: "windows-endpoint-02",
    os: "Windows",
    status: "active",
    lastSeenAt: new Date()
  },
  {
    name: "Linux Server 01",
    host: "linux-server-01",
    os: "Linux",
    status: "active",
    lastSeenAt: new Date()
  },
  {
    name: "Linux Server 02",
    host: "linux-server-02",
    os: "Linux",
    status: "offline",
    lastSeenAt: null
  }
];

async function seed() {
  const seedConfig = seedConfigSchema.safeParse({
    admin: { email: env.SEED_ADMIN_EMAIL, password: env.SEED_ADMIN_PASSWORD },
    analyst: {
      email: env.SEED_ANALYST_EMAIL,
      password: env.SEED_ANALYST_PASSWORD
    },
    viewer: {
      email: env.SEED_VIEWER_EMAIL,
      password: env.SEED_VIEWER_PASSWORD
    }
  });

  if (!seedConfig.success) {
    const details = seedConfig.error.issues
      .map((issue) => `${issue.path.join(".")}: ${issue.message}`)
      .join("; ");
    throw new Error(`Invalid seed credentials: ${details}`);
  }

  const users = [
    { name: "MAATDS Admin", role: "admin", ...seedConfig.data.admin },
    { name: "SOC Analyst", role: "analyst", ...seedConfig.data.analyst },
    { name: "SOC Viewer", role: "viewer", ...seedConfig.data.viewer }
  ];

  await connectDatabase();

  for (const user of users) {
    const passwordHash = await bcrypt.hash(user.password, 12);
    await User.findOneAndUpdate(
      { email: user.email.toLowerCase() },
      {
        $set: {
          name: user.name,
          passwordHash,
          role: user.role,
          status: "active"
        }
      },
      { upsert: true, new: true, runValidators: true, setDefaultsOnInsert: true }
    );
  }

  for (const endpoint of endpoints) {
    await Endpoint.findOneAndUpdate(
      { name: endpoint.name },
      { $set: endpoint },
      { upsert: true, new: true, runValidators: true, setDefaultsOnInsert: true }
    );
  }

  logger.info(
    { users: users.length, endpoints: endpoints.length },
    "Database seed complete"
  );
}

try {
  await seed();
} catch (error) {
  logger.error({ err: error }, "Database seed failed");
  process.exitCode = 1;
} finally {
  try {
    await disconnectDatabase();
  } catch (error) {
    logger.error({ err: error }, "Database disconnect failed after seeding");
    process.exitCode = 1;
  }
}
