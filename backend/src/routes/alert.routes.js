import { Router } from "express";
import { z } from "zod";
import { requireAuth, requireRole } from "../middleware/auth.js";
import { validate } from "../middleware/validate.js";
import { Alert } from "../models/index.js";
import { audit } from "../services/audit.js";
import { findAlert, formatAlert } from "../services/alertQueries.js";

const router = Router();
const querySchema = z.object({
  search: z.string().trim().max(120).optional(),
  severity: z.enum(["Critical", "High", "Medium", "Low"]).optional(),
  status: z
    .string()
    .optional()
    .transform((value) => value?.split(","))
    .pipe(
      z
        .array(z.enum(["Open", "Investigating", "Resolved"]))
        .optional()
    ),
  page: z.coerce.number().int().min(1).default(1),
  limit: z.coerce.number().int().min(1).max(100).default(20)
});

router.use(requireAuth);

router.get("/", validate(querySchema, "query"), async (req, res, next) => {
  try {
    const { search, severity, status, page, limit } = req.validatedQuery;
    const filter = {};
    if (severity) filter.severity = severity;
    if (status?.length) filter.status = { $in: status };
    if (search) {
      const escaped = search.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      filter.$or = [
        { id: { $regex: escaped, $options: "i" } },
        { threat: { $regex: escaped, $options: "i" } },
        { ip: { $regex: escaped, $options: "i" } },
        { severity: { $regex: escaped, $options: "i" } }
      ];
    }

    const [alerts, total] = await Promise.all([
      Alert.find(filter)
        .sort({ time: -1 })
        .skip((page - 1) * limit)
        .limit(limit),
      Alert.countDocuments(filter)
    ]);
    res.json({
      items: alerts.map(formatAlert),
      pagination: { page, limit, total, pages: Math.ceil(total / limit) }
    });
  } catch (error) {
    next(error);
  }
});

router.get(
  "/:id",
  validate(z.object({ id: z.string().max(40) }), "params"),
  async (req, res, next) => {
    try {
      const alert = await findAlert(req.params.id);
      if (!alert) {
        return res.status(404).json({
          error: { code: "ALERT_NOT_FOUND", message: "Alert not found." }
        });
      }
      res.json({ alert });
    } catch (error) {
      next(error);
    }
  }
);

router.patch(
  "/:id/status",
  requireRole("admin", "analyst"),
  validate(z.object({ id: z.string().max(40) }), "params"),
  validate(z.object({ status: z.enum(["Open", "Investigating", "Resolved"]) })),
  async (req, res, next) => {
    try {
      const alert = await findAlert(req.params.id);
      if (!alert) {
        return res.status(404).json({
          error: { code: "ALERT_NOT_FOUND", message: "Alert not found." }
        });
      }
      const from = alert.status;
      alert.status = req.body.status;
      await alert.save();
      await audit.log(req.user._id, "alert_status_change", "alert", alert._id, {
        from,
        to: alert.status
      });
      res.json({ alert: formatAlert(alert) });
    } catch (error) {
      next(error);
    }
  }
);

export default router;
