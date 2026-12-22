import { Router } from "express";
import { requireAuth } from "../middleware/auth.js";
import { Alert } from "../models/index.js";

const router = Router();

router.get("/summary", requireAuth, async (_req, res, next) => {
  try {
    const threatNames = [
      "Brute Force Attack",
      "SQL Injection",
      "XSS Attempt",
      "Port Scanning"
    ];
    const [groups, sources] = await Promise.all([
      Alert.aggregate([
        { $match: { threat: { $in: threatNames } } },
        { $group: { _id: "$threat", count: { $sum: 1 } } }
      ]),
      Alert.aggregate([
        { $match: { ip: { $type: "string", $ne: "" } } },
        { $group: { _id: "$ip", count: { $sum: 1 }, threat: { $first: "$threat" } } },
        { $sort: { count: -1 } },
        { $limit: 5 }
      ])
    ]);
    const counts = Object.fromEntries(groups.map((group) => [group._id, group.count]));
    res.json({
      bruteForce: counts["Brute Force Attack"] || 0,
      sqlInjection: counts["SQL Injection"] || 0,
      xss: counts["XSS Attempt"] || 0,
      portScanning: counts["Port Scanning"] || 0,
      topSources: sources.map((item) => ({
        ip: item._id,
        description: item.threat,
        count: item.count
      }))
    });
  } catch (error) {
    next(error);
  }
});

export default router;
