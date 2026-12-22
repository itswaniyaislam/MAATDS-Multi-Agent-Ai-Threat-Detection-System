import { Router } from "express";
import { z } from "zod";
import { requireAuth, requireRole } from "../middleware/auth.js";
import { validate } from "../middleware/validate.js";
import { Incident, Recommendation } from "../models/index.js";
import { audit } from "../services/audit.js";
import { appendTimeline } from "../services/incidentService.js";
import { executeSimulatedRecommendation } from "../services/responseExecutor.js";

const router = Router();

router.patch(
  "/:id",
  requireAuth,
  requireRole("admin", "analyst"),
  validate(z.object({ id: z.string().regex(/^[a-f\d]{24}$/i) }), "params"),
  validate(
    z.object({
      decision: z.enum(["approved", "rejected"]),
      comment: z.string().trim().max(2000).optional()
    })
  ),
  async (req, res, next) => {
    try {
      const previous = await Recommendation.findById(req.params.id);
      if (!previous) {
        return res.status(404).json({
          error: {
            code: "RECOMMENDATION_NOT_FOUND",
            message: "Recommendation not found."
          }
        });
      }
      if (previous.status !== "pending") {
        return res.status(409).json({
          error: {
            code: "RECOMMENDATION_ALREADY_DECIDED",
            message: "Recommendation has already been decided."
          }
        });
      }

      const recommendation = await Recommendation.findOneAndUpdate(
        { _id: previous._id, status: "pending" },
        {
          $set: {
            status: req.body.decision,
            decidedBy: req.user._id,
            decidedAt: new Date(),
            decisionComment: req.body.comment || "",
            executed: false
          }
        },
        { new: true, runValidators: true }
      );
      if (!recommendation) {
        return res.status(409).json({
          error: {
            code: "RECOMMENDATION_ALREADY_DECIDED",
            message: "Recommendation has already been decided."
          }
        });
      }

      const incident = await Incident.findById(recommendation.incidentId);
      const auditPromise = audit.log(
        req.user._id,
        `recommendation_${req.body.decision}`,
        "recommendation",
        recommendation._id,
        { incidentId: recommendation.incidentId }
      );
      if (req.body.decision === "approved") {
        await Promise.all([
          auditPromise,
          executeSimulatedRecommendation(recommendation, incident)
        ]);
        recommendation.executed = true;
        await recommendation.save();
      } else {
        await Promise.all([
          auditPromise,
          appendTimeline(incident._id, {
            type: "recommendation",
            description: `Recommendation ${recommendation.action} was rejected.`,
            actor: req.user.name,
            createdBy: req.user._id,
            metadata: {
              recommendationId: recommendation._id,
              comment: req.body.comment
            }
          })
        ]);
      }
      return res.json({ recommendation });
    } catch (error) {
      return next(error);
    }
  }
);

export default router;
