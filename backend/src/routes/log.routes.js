import { Router } from "express";
import { z } from "zod";
import { requireAuth } from "../middleware/auth.js";
import { validate } from "../middleware/validate.js";
import { Event } from "../models/index.js";

const router = Router();
const querySchema = z.object({
  source: z.enum(["wazuh", "syslog", "cloudtrail", "simulator"]).optional(),
  q: z.string().trim().max(120).optional(),
  page: z.coerce.number().int().min(1).default(1),
  limit: z.coerce.number().int().min(1).max(100).default(20)
});

router.get("/", requireAuth, validate(querySchema, "query"), async (req, res, next) => {
  try {
    const { source, q, page, limit } = req.validatedQuery;
    const filter = {};
    if (source) filter.source = source;
    if (q) {
      const escaped = q.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      filter.$or = [
        { message: { $regex: escaped, $options: "i" } },
        { host: { $regex: escaped, $options: "i" } },
        { user: { $regex: escaped, $options: "i" } },
        { srcIp: { $regex: escaped, $options: "i" } }
      ];
    }
    const [events, total] = await Promise.all([
      Event.find(filter)
        .sort({ timestamp: -1 })
        .skip((page - 1) * limit)
        .limit(limit)
        .lean(),
      Event.countDocuments(filter)
    ]);
    res.json({
      items: events.map((event) => ({
        message: event.message || event.action || "Security event",
        eventNo: event.eventId,
        source: event.source,
        timestamp: event.timestamp
      })),
      pagination: { page, limit, total, pages: Math.ceil(total / limit) }
    });
  } catch (error) {
    next(error);
  }
});

export default router;
