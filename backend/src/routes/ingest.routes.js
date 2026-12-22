import { Router } from "express";
import { z } from "zod";
import { requireIngestKey } from "../middleware/ingestKey.js";
import {
  normalizeCloudTrailInput,
  normalizeSyslogLine,
  normalizeWazuhAlert
} from "../services/ingestion/normalize.js";
import { saveNormalizedEvents } from "../services/ingestion/ingestService.js";

const router = Router();

router.post("/wazuh", requireIngestKey, async (req, res, next) => {
  try {
    const body = req.body?.alerts ?? req.body;
    const inputs = (Array.isArray(body) ? body : [body]).map(normalizeWazuhAlert);
    const results = await saveNormalizedEvents(inputs);
    res.status(202).json({
      accepted: results.length,
      events: results.map(({ event, alert }) => ({
        eventId: event.eventId,
        alertId: alert?.id || null
      }))
    });
  } catch (error) {
    next(error);
  }
});

router.post("/syslog", async (req, res, next) => {
  try {
    const lines =
      typeof req.body === "string"
        ? req.body.split(/\r?\n/).filter(Boolean)
        : z
            .object({
              message: z.string().min(1),
              host: z.string().optional(),
              timestamp: z.coerce.date().optional()
            })
            .parse(req.body);
    const inputs = Array.isArray(lines)
      ? lines.map((line) => normalizeSyslogLine(line))
      : [normalizeSyslogLine(lines.message, lines)];
    const results = await saveNormalizedEvents(inputs);
    res.status(202).json({
      accepted: results.length,
      events: results.map(({ event, alert }) => ({
        eventId: event.eventId,
        alertId: alert?.id || null
      }))
    });
  } catch (error) {
    next(error);
  }
});

router.post("/cloudtrail", async (req, res, next) => {
  try {
    const inputs = normalizeCloudTrailInput(req.body);
    const results = await saveNormalizedEvents(inputs);
    res.status(202).json({
      accepted: results.length,
      events: results.map(({ event, alert }) => ({
        eventId: event.eventId,
        alertId: alert?.id || null
      }))
    });
  } catch (error) {
    next(error);
  }
});

export default router;
