import jwt from "jsonwebtoken";
import { env } from "../config/env.js";
import { User } from "../models/index.js";

export async function requireAuth(req, res, next) {
  const [scheme, token] = (req.get("authorization") || "").split(" ");
  if (scheme !== "Bearer" || !token) {
    return res.status(401).json({
      error: { code: "UNAUTHENTICATED", message: "Authentication required." }
    });
  }

  try {
    const payload = jwt.verify(token, env.JWT_SECRET);
    if (typeof payload !== "object" || typeof payload.sub !== "string") {
      return res.status(401).json({
        error: { code: "INVALID_TOKEN", message: "Invalid authentication token." }
      });
    }

    const user = await User.findById(payload.sub).select("-passwordHash");
    if (!user || user.status !== "active") {
      return res.status(401).json({
        error: { code: "INVALID_TOKEN", message: "Invalid authentication token." }
      });
    }

    req.user = user;
    return next();
  } catch (error) {
    if (error instanceof jwt.JsonWebTokenError) {
      return res.status(401).json({
        error: { code: "INVALID_TOKEN", message: "Invalid authentication token." }
      });
    }
    return next(error);
  }
}

export function requireRole(...roles) {
  return (req, res, next) => {
    if (!req.user || !roles.includes(req.user.role)) {
      return res.status(403).json({
        error: { code: "FORBIDDEN", message: "Insufficient permissions." }
      });
    }
    return next();
  };
}
