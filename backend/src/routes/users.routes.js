import { Router } from "express";
import { z } from "zod";
import { requireAuth, requireRole } from "../middleware/auth.js";
import { validate } from "../middleware/validate.js";
import { User } from "../models/index.js";
import { audit } from "../services/audit.js";

const router = Router();

const listQuerySchema = z.object({
  page: z.coerce.number().int().min(1).default(1),
  limit: z.coerce.number().int().min(1).max(100).default(20)
});

const updateSchema = z
  .object({
    role: z.enum(["admin", "analyst", "viewer"]).optional(),
    status: z.enum(["active", "pending", "disabled"]).optional()
  })
  .refine((value) => Object.keys(value).length > 0, {
    message: "At least one of role or status is required."
  });

function safeUser(user) {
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

router.use(requireAuth, requireRole("admin"));

router.get("/", validate(listQuerySchema, "query"), async (req, res, next) => {
  try {
    const { page, limit } = req.validatedQuery;
    const [users, total] = await Promise.all([
      User.find()
        .select("-passwordHash")
        .sort({ createdAt: -1 })
        .skip((page - 1) * limit)
        .limit(limit),
      User.countDocuments()
    ]);

    res.json({
      items: users.map(safeUser),
      pagination: { page, limit, total, pages: Math.ceil(total / limit) }
    });
  } catch (error) {
    next(error);
  }
});

router.patch(
  "/:id",
  validate(z.object({ id: z.string().regex(/^[a-f\d]{24}$/i) }), "params"),
  validate(updateSchema),
  async (req, res, next) => {
    try {
      const user = await User.findById(req.params.id);
      if (!user) {
        return res.status(404).json({
          error: { code: "USER_NOT_FOUND", message: "User not found." }
        });
      }

      if (
        String(user._id) === String(req.user._id) &&
        ((req.body.role && req.body.role !== "admin") ||
          req.body.status === "disabled")
      ) {
        return res.status(400).json({
          error: {
            code: "SELF_CHANGE_NOT_ALLOWED",
            message: "An admin cannot demote or disable their own account."
          }
        });
      }

      const previousStatus = user.status;
      const previousRole = user.role;
      if (req.body.role) user.role = req.body.role;
      if (req.body.status) user.status = req.body.status;
      await user.save();

      if (previousStatus !== user.status) {
        const action =
          previousStatus === "pending" && user.status === "active"
            ? "approve_user"
            : "status_change";
        await audit.log(req.user._id, action, "user", user._id, {
          from: previousStatus,
          to: user.status
        });
      }
      if (previousRole !== user.role) {
        await audit.log(req.user._id, "role_change", "user", user._id, {
          from: previousRole,
          to: user.role
        });
      }

      return res.json({ user: safeUser(user) });
    } catch (error) {
      return next(error);
    }
  }
);

export default router;
