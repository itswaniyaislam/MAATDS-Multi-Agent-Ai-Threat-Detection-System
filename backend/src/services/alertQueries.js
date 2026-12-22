import { Alert } from "../models/index.js";

export async function findAlert(id) {
  if (/^[a-f\d]{24}$/i.test(id)) return Alert.findById(id);
  return Alert.findOne({ id });
}

export function formatAlert(alert) {
  return {
    id: alert.id,
    threat: alert.threat,
    ip: alert.ip || "",
    severity: alert.severity,
    time: new Date(alert.time).toISOString().slice(11, 19),
    status: alert.status
  };
}
