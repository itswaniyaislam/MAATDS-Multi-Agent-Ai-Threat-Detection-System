import { Router } from "express";
import { requireAuth, requireRole } from "../middleware/auth.js";
import { listScenarios } from "../services/simulator/scenarios.js";
import { runScenario } from "../services/simulator/simulatorService.js";

const router = Router();

router.get("/scenarios", (_req, res) => {
  res.json({ scenarios: listScenarios() });
});

router.post(
  "/:scenario",
  requireAuth,
  requireRole("admin", "analyst"),
  async (req, res, next) => {
    try {
      const result = await runScenario(req.params.scenario);
      res.status(201).json(result);
    } catch (error) {
      next(error);
    }
  }
);

export default router;
