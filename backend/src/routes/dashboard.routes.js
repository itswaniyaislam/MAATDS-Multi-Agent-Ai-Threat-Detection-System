import { Router } from "express";
import { requireAuth } from "../middleware/auth.js";
import { validate } from "../middleware/validate.js";
import { Alert, Endpoint, Event, Incident } from "../models/index.js";
import { z } from "zod";

const router = Router();
router.use(requireAuth);

async function countEvents(from, to) {
  return Event.countDocuments({
    timestamp: { $gte: from, ...(to ? { $lt: to } : {}) }
  });
}

function deltaPercent(current, previous) {
  if (previous === 0) return current === 0 ? 0 : 100;
  return Math.round(((current - previous) / previous) * 1000) / 10;
}

router.get("/summary", async (_req, res, next) => {
  try {
    const now = new Date();
    const currentStart = new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000);
    const previousStart = new Date(now.getTime() - 14 * 24 * 60 * 60 * 1000);
    const [
      totalEvents,
      previousEvents,
      criticalAlerts,
      previousCriticalAlerts,
      activeAgents,
      totalAgents,
      openIncidents
    ] = await Promise.all([
      countEvents(currentStart),
      countEvents(previousStart, currentStart),
      Alert.countDocuments({ severity: "Critical", time: { $gte: currentStart } }),
      Alert.countDocuments({
        severity: "Critical",
        time: { $gte: previousStart, $lt: currentStart }
      }),
      Endpoint.countDocuments({ status: "active" }),
      Endpoint.countDocuments(),
      Incident.countDocuments({ status: { $in: ["open", "investigating", "contained"] } })
    ]);
    res.json({
      totalEvents,
      totalEventsDeltaPct: deltaPercent(totalEvents, previousEvents),
      criticalAlerts,
      criticalDeltaPct: deltaPercent(criticalAlerts, previousCriticalAlerts),
      activeAgents,
      totalAgents,
      openIncidents
    });
  } catch (error) {
    next(error);
  }
});

router.get(
  "/activity",
  validate(z.object({ range: z.enum(["7d"]).default("7d") }), "query"),
  async (req, res, next) => {
  try {
    const end = new Date();
    const start = new Date(end.getTime() - 7 * 24 * 60 * 60 * 1000);
    const bucketMs = (end.getTime() - start.getTime()) / 12;
    const buckets = await Event.aggregate([
      { $match: { timestamp: { $gte: start, $lte: end } } },
      {
        $bucket: {
          groupBy: "$timestamp",
          boundaries: Array.from({ length: 13 }, (_, index) =>
            new Date(start.getTime() + bucketMs * index)
          ),
          default: "outside",
          output: { count: { $sum: 1 } }
        }
      }
    ]);
    const counts = Array.from({ length: 12 }, (_, index) => {
      const boundary = new Date(start.getTime() + bucketMs * index).getTime();
      return buckets.find((bucket) => new Date(bucket._id).getTime() === boundary)?.count || 0;
    });
    const max = Math.max(1, ...counts);
    const data = counts.map((count, index) => ({
      label: new Date(start.getTime() + bucketMs * index).toLocaleDateString("en", {
        weekday: "short",
        hour: "2-digit"
      }),
      count,
      height: Math.max(0, Math.min(100, Math.round((count / max) * 100)))
    }));
    res.json({ range: req.validatedQuery.range, buckets: data });
  } catch (error) {
    next(error);
  }
  }
);

router.get("/severity", async (_req, res, next) => {
  try {
    const grouped = await Alert.aggregate([
      { $group: { _id: "$severity", count: { $sum: 1 } } }
    ]);
    const counts = Object.fromEntries(grouped.map((item) => [item._id, item.count]));
    res.json({
      critical: counts.Critical || 0,
      high: counts.High || 0,
      medium: counts.Medium || 0,
      low: counts.Low || 0
    });
  } catch (error) {
    next(error);
  }
});

export default router;
