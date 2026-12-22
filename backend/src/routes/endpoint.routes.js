import { Router } from "express";
import { requireAuth } from "../middleware/auth.js";
import { Endpoint } from "../models/index.js";

const router = Router();

router.get("/", requireAuth, async (_req, res, next) => {
  try {
    const endpoints = await Endpoint.find()
      .select("name os status")
      .sort({ name: 1 })
      .lean();
    res.json(
      endpoints.map(({ name, os, status }) => ({ name, os, status }))
    );
  } catch (error) {
    next(error);
  }
});

export default router;
