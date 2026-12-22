import { AuditLog } from "../models/index.js";

export async function log(userId, action, targetType, targetId, meta = {}) {
  return AuditLog.create({
    actor: userId || undefined,
    action,
    resourceType: targetType,
    resourceId: targetId ? String(targetId) : undefined,
    details: meta
  });
}

export const audit = { log };
