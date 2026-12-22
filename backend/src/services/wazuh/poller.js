import cron from "node-cron";
import { env } from "../../config/env.js";
import { pollWazuhSafely } from "./wazuhClient.js";

let task;

export function startWazuhPoller() {
  if (!env.WAZUH_POLL_ENABLED || task) return task || null;
  void pollWazuhSafely();
  task = cron.schedule("*/30 * * * * *", () => {
    void pollWazuhSafely();
  });
  return task;
}

export function stopWazuhPoller() {
  task?.stop();
  task = undefined;
}
