import app from "./app.js";
import { connectDatabase, disconnectDatabase } from "./config/database.js";
import { env } from "./config/env.js";
import { logger } from "./utils/logger.js";
import { startWazuhPoller, stopWazuhPoller } from "./services/wazuh/poller.js";

const server = app.listen(env.PORT, () => {
  logger.info({ port: env.PORT }, "API server listening");
});

connectDatabase()
  .then(() => startWazuhPoller())
  .catch((error) => {
    logger.error({ err: error }, "MongoDB connection failed");
  });

let shuttingDown = false;

function shutdown(signal) {
  if (shuttingDown) {
    return;
  }
  shuttingDown = true;

  logger.info({ signal }, "Shutting down API server");
  stopWazuhPoller();
  server.close(async (error) => {
    if (error) {
      logger.error({ err: error }, "Failed to close API server cleanly");
      process.exitCode = 1;
    }

    try {
      await disconnectDatabase();
    } catch (disconnectError) {
      logger.error({ err: disconnectError }, "Failed to disconnect from MongoDB");
      process.exitCode = 1;
    }
  });
}

process.once("SIGINT", () => shutdown("SIGINT"));
process.once("SIGTERM", () => shutdown("SIGTERM"));
