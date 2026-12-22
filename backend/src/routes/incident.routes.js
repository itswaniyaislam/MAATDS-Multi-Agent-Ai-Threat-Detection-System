import { Router } from "express";
import { z } from "zod";
import { requireAuth, requireRole } from "../middleware/auth.js";
import { validate } from "../middleware/validate.js";
import {
  Alert,
  AgentRun,
  Evidence,
  Incident,
  Recommendation,
  TimelineEntry
} from "../models/index.js";
import { audit } from "../services/audit.js";
import { appendTimeline, findIncident } from "../services/incidentService.js";

const router = Router();
const idSchema = z.string().regex(/^(?:[a-f\d]{24}|INC-\d{3,})$/i);
const querySchema = z.object({
  status: z
    .string()
    .optional()
    .transform((value) => value?.split(","))
    .pipe(
      z
        .array(z.enum(["open", "investigating", "contained", "resolved", "closed"]))
        .optional()
    ),
  severity: z.enum(["Critical", "High", "Medium", "Low"]).optional(),
  search: z.string().trim().max(120).optional(),
  page: z.coerce.number().int().min(1).default(1),
  limit: z.coerce.number().int().min(1).max(100).default(20)
});
const statusSchema = z.object({
  status: z.enum(["open", "investigating", "contained", "resolved", "closed"])
});
const transitionMap = {
  open: ["investigating"],
  investigating: ["contained"],
  contained: ["resolved"],
  resolved: ["closed"],
  closed: []
};
const alertStatus = {
  open: "Open",
  investigating: "Investigating",
  contained: "Investigating",
  resolved: "Resolved",
  closed: "Resolved"
};

router.use(requireAuth);

router.get("/", validate(querySchema, "query"), async (req, res, next) => {
  try {
    const { page, limit, status, severity, search } = req.validatedQuery;
    const filter = {};
    if (status?.length) filter.status = { $in: status };
    if (severity) filter.severity = severity;
    if (search) {
      const escaped = search.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      filter.$or = [
        { id: { $regex: escaped, $options: "i" } },
        { title: { $regex: escaped, $options: "i" } },
        { summary: { $regex: escaped, $options: "i" } }
      ];
    }
    const [items, total] = await Promise.all([
      Incident.find(filter)
        .sort({ openedAt: -1 })
        .skip((page - 1) * limit)
        .limit(limit),
      Incident.countDocuments(filter)
    ]);
    res.json({
      items,
      pagination: { page, limit, total, pages: Math.ceil(total / limit) }
    });
  } catch (error) {
    next(error);
  }
});

router.get(
  "/:id",
  validate(z.object({ id: idSchema }), "params"),
  async (req, res, next) => {
    try {
      const incident = await findIncident(req.params.id);
      if (!incident) {
        return res.status(404).json({
          error: { code: "INCIDENT_NOT_FOUND", message: "Incident not found." }
        });
      }

      const [alerts, evidence, timeline, recommendations, agentRuns] =
        await Promise.all([
          Alert.find({ _id: { $in: incident.alertIds } }).sort({ time: 1 }),
          Evidence.find({ incidentId: incident._id }).sort({ collectedAt: 1 }),
          TimelineEntry.find({ incidentId: incident._id }).sort({ timestamp: 1 }),
          Recommendation.find({ incidentId: incident._id }).sort({ createdAt: 1 }),
          AgentRun.find({ incidentId: incident._id }).sort({ createdAt: 1 })
        ]);
      res.json({ incident, alerts, evidence, timeline, recommendations, agentRuns });
    } catch (error) {
      next(error);
    }
  }
);

router.patch(
  "/:id/status",
  requireRole("admin", "analyst"),
  validate(z.object({ id: idSchema }), "params"),
  validate(statusSchema),
  async (req, res, next) => {
    try {
      const incident = await findIncident(req.params.id);
      if (!incident) {
        return res.status(404).json({
          error: { code: "INCIDENT_NOT_FOUND", message: "Incident not found." }
        });
      }
      if (!transitionMap[incident.status].includes(req.body.status)) {
        return res.status(409).json({
          error: {
            code: "INVALID_STATUS_TRANSITION",
            message: `Cannot transition incident from ${incident.status} to ${req.body.status}.`
          }
        });
      }

      const from = incident.status;
      const updated = await Incident.findOneAndUpdate(
        { _id: incident._id, status: from },
        {
          $set: {
            status: req.body.status,
            ...(req.body.status === "closed" ? { closedAt: new Date() } : {})
          }
        },
        { new: true, runValidators: true }
      );
      if (!updated) {
        return res.status(409).json({
          error: { code: "STATUS_CONFLICT", message: "Incident changed concurrently." }
        });
      }

      await Promise.all([
        Alert.updateMany(
          { _id: { $in: updated.alertIds } },
          { $set: { status: alertStatus[updated.status] } }
        ),
        appendTimeline(updated._id, {
          type: "status",
          description: `Incident status changed from ${from} to ${updated.status}.`,
          actor: req.user.name,
          createdBy: req.user._id,
          metadata: { from, to: updated.status }
        }),
        audit.log(req.user._id, "incident_status_change", "incident", updated._id, {
          from,
          to: updated.status
        })
      ]);
      return res.json({ incident: updated });
    } catch (error) {
      return next(error);
    }
  }
);

router.post(
  "/:id/notes",
  requireRole("admin", "analyst"),
  validate(z.object({ id: idSchema }), "params"),
  validate(z.object({ text: z.string().trim().min(1).max(5000) })),
  async (req, res, next) => {
    try {
      const incident = await findIncident(req.params.id);
      if (!incident) {
        return res.status(404).json({
          error: { code: "INCIDENT_NOT_FOUND", message: "Incident not found." }
        });
      }
      const note = await appendTimeline(incident._id, {
        type: "note",
        description: req.body.text,
        actor: req.user.name,
        createdBy: req.user._id
      });
      await audit.log(req.user._id, "incident_note", "incident", incident._id);
      return res.status(201).json({ note });
    } catch (error) {
      return next(error);
    }
  }
);

router.post(
  "/:id/evidence",
  requireRole("admin", "analyst"),
  validate(z.object({ id: idSchema }), "params"),
  validate(
    z.object({
      text: z.string().trim().min(1).max(100_000),
      title: z.string().trim().max(200).optional()
    })
  ),
  async (req, res, next) => {
    try {
      const incident = await findIncident(req.params.id);
      if (!incident) {
        return res.status(404).json({
          error: { code: "INCIDENT_NOT_FOUND", message: "Incident not found." }
        });
      }
      const evidence = await Evidence.create({
        incidentId: incident._id,
        type: "note",
        title: req.body.title || "Analyst evidence",
        description: req.body.text,
        collectedBy: req.user._id
      });
      await appendTimeline(incident._id, {
        type: "evidence",
        description: `Evidence added: ${evidence.title}.`,
        actor: req.user.name,
        createdBy: req.user._id,
        metadata: { evidenceId: evidence._id }
      });
      await audit.log(req.user._id, "incident_evidence", "incident", incident._id);
      return res.status(201).json({ evidence });
    } catch (error) {
      return next(error);
    }
  }
);

router.post(
  "/:id/analyze",
  requireRole("admin", "analyst"),
  validate(z.object({ id: idSchema }), "params"),
  async (req, res, next) => {
    try {
      const incident = await findIncident(req.params.id);
      if (!incident) {
        return res.status(404).json({
          error: { code: "INCIDENT_NOT_FOUND", message: "Incident not found." }
        });
      }
      const { enqueueAlert } = await import("../../../agents/orchestrator.js");
      const results = await Promise.all(
        incident.alertIds.map((alertId) => enqueueAlert(String(alertId)))
      );
      return res.json({ incident: results.find(Boolean) || incident });
    } catch (error) {
      return next(error);
    }
  }
);

export default router;
