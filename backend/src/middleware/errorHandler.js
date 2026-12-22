import { logger } from "../utils/logger.js";

export function notFoundHandler(_req, _res, next) {
  const error = new Error("Route not found");
  error.statusCode = 404;
  error.code = "NOT_FOUND";
  next(error);
}

export function errorHandler(error, _req, res, _next) {
  if (error?.name === "ZodError" || error?.type === "entity.parse.failed") {
    return res.status(400).json({
      error: {
        code: "VALIDATION_ERROR",
        message: "Request validation failed.",
        issues: error.issues || [{ message: "Malformed JSON request body." }]
      }
    });
  }

  if (error?.name === "ValidationError" || error?.name === "CastError") {
    return res.status(400).json({
      error: { code: "INVALID_INPUT", message: "Request data is invalid." }
    });
  }
  if (error?.code === 11000) {
    return res.status(409).json({
      error: { code: "DUPLICATE_RESOURCE", message: "Resource already exists." }
    });
  }

  const statusCode =
    Number.isInteger(error.statusCode) && error.statusCode >= 400
      ? error.statusCode
      : 500;
  const code = error.code || (statusCode === 500 ? "INTERNAL_ERROR" : "REQUEST_ERROR");
  const message =
    statusCode === 500 ? "An unexpected error occurred" : error.message;

  if (statusCode >= 500) {
    logger.error({ err: error }, "Request failed");
  }

  res.status(statusCode).json({
    error: {
      code,
      message
    }
  });
}
