import mongoose from "mongoose";

const blockedIpSchema = new mongoose.Schema(
  {
    ip: { type: String, required: true, unique: true, trim: true },
    reason: { type: String, default: "" },
    recommendationId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Recommendation"
    },
    simulated: {
      type: Boolean,
      default: true,
      required: true,
      validate: {
        validator: (value) => value === true,
        message: "Blocked IP records must remain simulated."
      }
    },
    blockedAt: { type: Date, default: Date.now, required: true },
    expiresAt: { type: Date, default: null }
  },
  { collection: "blocked_ips", timestamps: true }
);

export const BlockedIp =
  mongoose.models.BlockedIp ?? mongoose.model("BlockedIp", blockedIpSchema);
export default BlockedIp;
