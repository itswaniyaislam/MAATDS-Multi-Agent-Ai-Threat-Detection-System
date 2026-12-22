import "dotenv/config";

const scenario = process.argv[2];
const apiUrl = process.env.API_URL || "http://localhost:4000";

if (!scenario) {
  console.error("Usage: npm run simulate -- <scenario>");
  process.exitCode = 2;
} else {
  try {
    let token = process.env.SIMULATOR_TOKEN;
    if (!token) {
      const login = await fetch(`${apiUrl}/api/auth/login`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          email: process.env.SEED_ADMIN_EMAIL,
          password: process.env.SEED_ADMIN_PASSWORD
        })
      });
      if (!login.ok) {
        throw new Error(
          "Could not authenticate simulator; set SIMULATOR_TOKEN or valid seed admin credentials."
        );
      }
      token = (await login.json()).token;
    }

    const response = await fetch(`${apiUrl}/api/simulate/${encodeURIComponent(scenario)}`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json"
      },
      body: "{}"
    });
    const result = await response.json();
    if (!response.ok) {
      throw new Error(result.error?.message || `Simulation failed (${response.status}).`);
    }
    console.log(JSON.stringify(result, null, 2));
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
