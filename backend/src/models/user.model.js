import mongoose from "mongoose";

const userSchema = new mongoose.Schema(
  {
    name: { type: String, required: true, trim: true },
    email: {
      type: String,
      required: true,
      unique: true,
      lowercase: true,
      trim: true
    },
    passwordHash: { type: String, required: true, select: false },
    role: {
      type: String,
      enum: ["admin", "analyst", "viewer"],
      default: "viewer",
      required: true
    },
    status: {
      type: String,
      enum: ["active", "pending", "disabled"],
      default: "pending",
      required: true
    },
    lastLoginAt: { type: Date, default: null }
  },
  { collection: "users", timestamps: true }
);

export const User = mongoose.models.User ?? mongoose.model("User", userSchema);
export default User;
