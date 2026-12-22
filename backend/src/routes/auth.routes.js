import { Router } from "express";
import { rateLimit } from "express-rate-limit";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import { z } from "zod";
import { env } from "../config/env.js";
import { requireAuth } from "../middleware/auth.js";
import { validate } from "../middleware/validate.js";
import { User } from "../models/index.js";
import { audit } from "../services/audit.js";

const router = Router();
const loginLimit = rateLimit({
  windowMs: 60 * 1000,
  limit: 5,
  standardHeaders: true,
  legacyHeaders: false,
  skip: () => env.NODE_ENV === "test",
  handler: (_req, res) =>
    res.status(429).json({
      error: {
        code: "RATE_LIMITED",
        message: "Too many authentication attempts. Try again in a minute."
      }
    })
});

const loginSchema = z.object({
  email: z.string().email().transform((value) => value.trim().toLowerCase()),
  password: z.string().min(1)
});

const registerSchema = z.object({
  name: z.string().trim().min(1).max(120),
  email: z.string().email().transform((value) => value.trim().toLowerCase()),
  password: z
    .string()
    .min(8)
    .max(256)
    .regex(/[A-Za-z]/, "Password must contain a letter.")
    .regex(/\d/, "Password must contain a number.")
});

function publicUser(user) {
  return {
    id: String(user._id),
    name: user.name,
    email: user.email,
    role: user.role,
    status: user.status,
    createdAt: user.createdAt,
    lastLoginAt: user.lastLoginAt
  };
}

router.post("/login", loginLimit, validate(loginSchema), async (req, res, next) => {
  try {
    const user = await User.findOne({ email: req.body.email }).select(
      "+passwordHash"
    );
    if (!user || !(await bcrypt.compare(req.body.password, user.passwordHash))) {
      return res.status(401).json({
        error: { code: "INVALID_CREDENTIALS", message: "Invalid email or password." }
      });
    }

    if (user.status !== "active") {
      return res.status(403).json({
        error: {
          code: "ACCOUNT_NOT_ACTIVE",
          message: "Account awaiting admin approval"
        }
      });
    }

    user.lastLoginAt = new Date();
    await user.save();
    await audit.log(user._id, "login", "user", user._id);
    const token = jwt.sign(
      { role: user.role },
      env.JWT_SECRET,
      { subject: String(user._id), expiresIn: env.JWT_EXPIRES_IN }
    );

    return res.json({ token, user: publicUser(user) });
  } catch (error) {
    return next(error);
  }
});

router.post(
  "/register",
  loginLimit,
  validate(registerSchema),
  async (req, res, next) => {
    try {
      const status = env.SIGNUP_AUTO_APPROVE ? "active" : "pending";
      const existing = await User.findOne({ email: req.body.email }).select("_id");
      if (!existing) {
        const passwordHash = await bcrypt.hash(req.body.password, 12);
        const user = await User.create({
          name: req.body.name,
          email: req.body.email,
          passwordHash,
          role: "viewer",
          status
        });
        await audit.log(null, "register", "user", user._id, {
          status: user.status
        });
      } else {
        await audit.log(null, "register", "user", null);
      }

      return res.status(202).json({
        message:
          "Registration received. If pending, your account is awaiting admin approval."
      });
    } catch (error) {
      if (error.code === 11000) {
        try {
          await audit.log(null, "register", "user", null);
          return res.status(202).json({
            message:
              "Registration received. If pending, your account is awaiting admin approval."
          });
        } catch (auditError) {
          return next(auditError);
        }
      }
      return next(error);
    }
  }
);

router.get("/me", requireAuth, (req, res) => {
  res.json({ user: publicUser(req.user) });
});

export default router;
