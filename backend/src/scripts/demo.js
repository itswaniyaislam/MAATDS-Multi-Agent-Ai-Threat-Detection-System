import "dotenv/config";
import { spawn } from "node:child_process";

const apiUrl = process.env.API_URL || "http://localhost:4000";
const scenarios = [
  "brute_force_ssh",
  "sql_injection",
  "port_scan",
  "xss_attempt",
  "aws_access_key_created"
];

function runSeed() {
  return new Promise((resolve, reject) => {
    const child = spawn(
      process.execPath,
      ["backend/src/scripts/seed.js"],
      { stdio: "inherit", env: process.env }
    );
    child.once("error", reject);
    child.once("exit", (code) => {
      if (code === 0) resolve();
      else reject(new Error(`Database seeding exited with status ${code}.`));
    });
  });
}

await runSeed();

const login = await fetch(`${apiUrl}/api/auth/login`, {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({
    email: process.env.SEED_ADMIN_EMAIL,
    password: process.env.SEED_ADMIN_PASSWORD
  })
});
if (!login.ok) {
  throw new Error("Demo login failed; verify the seed admin credentials.");
}
const { token } = await login.json();

for (let index = 0; index < scenarios.length; index += 1) {
  const scenario = scenarios[index];
  const response = await fetch(
    `${apiUrl}/api/simulate/${encodeURIComponent(scenario)}`,
    {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json"
      },
      body: "{}"
    }
  );
  const result = await response.json();
  if (!response.ok) {
    throw new Error(result.error?.message || `Scenario ${scenario} failed.`);
  }
  console.log(JSON.stringify(result));
  if (index < scenarios.length - 1) {
    await new Promise((resolve) => setTimeout(resolve, 10_000));
  }
}
