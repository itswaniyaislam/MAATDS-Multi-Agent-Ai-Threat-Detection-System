import { Router } from "express";
import mongoose from "mongoose";

const router = Router();

function getDatabaseStatus() {
  switch (mongoose.connection.readyState) {
    case 1:
      return "connected";
    case 2:
      return "connecting";
    case 3:
      return "disconnecting";
    default:
      return "disconnected";
  }
}

router.get("/", (_req, res) => {
  res.json({
    status: "ok",
    uptime: process.uptime(),
    db: getDatabaseStatus()
  });
});

export default router;
