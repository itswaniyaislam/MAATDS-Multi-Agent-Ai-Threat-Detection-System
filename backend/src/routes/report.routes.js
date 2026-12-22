import { Router } from "express";
import { z } from "zod";
import { requireAuth, requireRole } from "../middleware/auth.js";
import { validate } from "../middleware/validate.js";
import { Alert, Event, Incident, Report } from "../models/index.js";

const router = Router();

router.get("/summary", requireAuth, async (_req, res, next) => {
  try {
    const [totalEvents, incidents] = await Promise.all([
      Event.countDocuments(),
      Incident.countDocuments()
    ]);
    res.json({ totalEvents, incidents });
  } catch (error) {
    next(error);
  }
});

router.post(
  "/generate",
  requireAuth,
  requireRole("admin", "analyst"),
  validate(
    z.object({
      from: z.coerce.date(),
      to: z.coerce.date()
    }).refine((value) => value.from < value.to, {
      message: "'from' must be earlier than 'to'."
    })
  ),
  async (req, res, next) => {
    try {
      const range = { $gte: req.body.from, $lt: req.body.to };
      const [totalEvents, severity, threats, topSources, incidents] =
        await Promise.all([
          Event.countDocuments({ timestamp: range }),
          Alert.aggregate([
            { $match: { time: range } },
            { $group: { _id: "$severity", count: { $sum: 1 } } }
          ]),
          Alert.aggregate([
            { $match: { time: range } },
            { $group: { _id: "$threat", count: { $sum: 1 } } },
            { $sort: { count: -1 } }
          ]),
          Event.aggregate([
            { $match: { timestamp: range, srcIp: { $type: "string", $ne: "" } } },
            { $group: { _id: "$srcIp", count: { $sum: 1 } } },
            { $sort: { count: -1 } },
            { $limit: 5 }
          ]),
          Incident.find({
            openedAt: range,
            status: { $in: ["resolved", "closed"] }
          })
            .select("openedAt closedAt updatedAt")
            .lean()
        ]);
      const responseTimes = incidents
        .map((incident) =>
          incident.closedAt
            ? incident.closedAt.getTime() - incident.openedAt.getTime()
            : incident.updatedAt.getTime() - incident.openedAt.getTime()
        )
        .filter((duration) => duration >= 0);
      const content = {
        from: req.body.from,
        to: req.body.to,
        totalEvents,
        incidents: incidents.length,
        countsBySeverity: Object.fromEntries(
          severity.map((item) => [item._id, item.count])
        ),
        countsByThreat: Object.fromEntries(
          threats.map((item) => [item._id, item.count])
        ),
        meanTimeToRespondMs: responseTimes.length
          ? Math.round(responseTimes.reduce((sum, value) => sum + value, 0) / responseTimes.length)
          : 0,
        topSources: topSources.map((item) => ({ ip: item._id, count: item.count }))
      };
      const report = await Report.create({
        generatedBy: req.user._id,
        format: "json",
        status: "completed",
        content,
        generatedAt: new Date()
      });
      res.status(201).json({ report });
    } catch (error) {
      next(error);
    }
  }
);

export default router;
