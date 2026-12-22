import { timingSafeEqual } from "node:crypto";
import { env } from "../config/env.js";

export function requireIngestKey(req, res, next) {
  const supplied = req.get("x-ingest-key") || "";
  const expected = env.INGEST_API_KEY;
  const suppliedBuffer = Buffer.from(supplied);
  const expectedBuffer = Buffer.from(expected);
  const valid =
    expected.length > 0 &&
    suppliedBuffer.length === expectedBuffer.length &&
    timingSafeEqual(suppliedBuffer, expectedBuffer);

  if (!valid) {
    return res.status(expected ? 401 : 503).json({
      error: {
        code: expected ? "INVALID_INGEST_KEY" : "INGEST_NOT_CONFIGURED",
        message: expected ? "Invalid ingestion key." : "Ingestion key is not configured."
      }
    });
  }
  return next();
}
