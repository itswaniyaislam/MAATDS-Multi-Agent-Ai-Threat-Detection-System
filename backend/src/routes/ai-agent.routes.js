import { Router } from "express";
import { z } from "zod";
import { requireAuth } from "../middleware/auth.js";
import { validate } from "../middleware/validate.js";
import { AgentRun, Incident } from "../models/index.js";

const router = Router();
const knownAgents = ["detection", "investigation", "risk_analysis", "response"];

router.get("/", requireAuth, async (_req, res, next) => {
  try {
    const since = new Date(Date.now() - 24 * 60 * 60 * 1000);
    const summaries = await AgentRun.aggregate([
      { $match: { agent: { $in: knownAgents } } },
      {
        $group: {
          _id: "$agent",
          lastRun: { $max: "$createdAt" },
          runs24h: { $sum: { $cond: [{ $gte: ["$createdAt", since] }, 1, 0] } },
          avgLatencyMs: { $avg: "$latencyMs" },
          rulesRuns: { $sum: { $cond: [{ $eq: ["$source", "rules"] }, 1, 0] } },
          total: { $sum: 1 }
        }
      }
    ]);
    const data = Object.fromEntries(summaries.map((item) => [item._id, item]));
    res.json({
      agents: knownAgents.map((name) => {
        const item = data[name];
        return {
          name,
          lastRun: item?.lastRun || null,
          runs24h: item?.runs24h || 0,
          avgLatencyMs: Math.round(item?.avgLatencyMs || 0),
          fallbackRate: item?.total
            ? Math.round((item.rulesRuns / item.total) * 100)
            : 0
        };
      })
    });
  } catch (error) {
    next(error);
  }
});

router.get(
  "/runs",
  requireAuth,
  validate(
    z.object({
      incidentId: z.string().regex(/^(?:[a-f\d]{24}|INC-\d{3,})$/i).optional(),
      page: z.coerce.number().int().min(1).default(1),
      limit: z.coerce.number().int().min(1).max(100).default(20)
    }),
    "query"
  ),
  async (req, res, next) => {
    try {
      const { incidentId, page, limit } = req.validatedQuery;
      let filter = {};
      if (incidentId) {
        const incident = /^[a-f\d]{24}$/i.test(incidentId)
          ? await Incident.findById(incidentId).select("_id")
          : await Incident.findOne({ id: incidentId }).select("_id");
        filter.incidentId = incident?._id || null;
      }
      const [items, total] = await Promise.all([
        AgentRun.find(filter)
          .sort({ createdAt: -1 })
          .skip((page - 1) * limit)
          .limit(limit),
        AgentRun.countDocuments(filter)
      ]);
      res.json({
        items,
        pagination: { page, limit, total, pages: Math.ceil(total / limit) }
      });
    } catch (error) {
      next(error);
    }
  }
);

export default router;
