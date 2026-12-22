import { Router } from "express";
import { z } from "zod";
import { requireAuth, requireRole } from "../middleware/auth.js";
import { validate } from "../middleware/validate.js";
import { Scan, Vulnerability } from "../models/index.js";
import { audit } from "../services/audit.js";
import { isAllowedTarget, scanTarget } from "../services/scannerService.js";

const router = Router();

router.post(
  "/",
  requireAuth,
  requireRole("admin", "analyst"),
  validate(z.object({ target: z.string().trim().min(1).max(253) })),
  async (req, res, next) => {
    const target = req.body.target;
    try {
      if (!isAllowedTarget(target)) {
        await audit.log(req.user._id, "scan_denied", "scan", target, { target });
        return res.status(403).json({
          error: {
            code: "SCAN_TARGET_NOT_ALLOWED",
            message: "Scan target is not in SCAN_ALLOWLIST."
          }
        });
      }

      await audit.log(req.user._id, "scan_requested", "scan", target, { target });
      const result = await scanTarget(target, req.user._id);
      return res.status(201).json(result);
    } catch (error) {
      return next(error);
    }
  }
);

router.get("/status", requireAuth, async (_req, res, next) => {
  try {
    const counts = await Scan.aggregate([
      { $group: { _id: "$status", count: { $sum: 1 } } }
    ]);
    res.json(Object.fromEntries(counts.map((item) => [item._id, item.count])));
  } catch (error) {
    next(error);
  }
});

router.get(
  "/:id",
  requireAuth,
  validate(z.object({ id: z.string().regex(/^[a-f\d]{24}$/i) }), "params"),
  async (req, res, next) => {
    try {
      const scan = await Scan.findById(req.params.id);
      if (!scan) {
        return res.status(404).json({
          error: { code: "SCAN_NOT_FOUND", message: "Scan not found." }
        });
      }
      const vulnerabilities = await Vulnerability.find({ scanId: scan._id });
      return res.json({ scan, vulnerabilities });
    } catch (error) {
      return next(error);
    }
  }
);

export default router;
