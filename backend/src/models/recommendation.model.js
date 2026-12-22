import mongoose from "mongoose";

const recommendationSchema = new mongoose.Schema(
  {
    incidentId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Incident",
      required: true
    },
    action: {
      type: String,
      enum: [
        "block_ip",
        "disable_user",
        "isolate_host",
        "reset_password",
        "escalate",
        "monitor"
      ],
      required: true
    },
    target: { type: String, required: true, trim: true },
    rationale: { type: String, required: true, trim: true },
    confidence: { type: Number, min: 0, max: 1, required: true },
    status: {
      type: String,
      enum: ["pending", "approved", "rejected"],
      default: "pending",
      required: true
    },
    decidedBy: { type: mongoose.Schema.Types.ObjectId, ref: "User" },
    decidedAt: { type: Date, default: null },
    decisionComment: { type: String, default: "" },
    executed: { type: Boolean, default: false, required: true },
    simulated: {
      type: Boolean,
      default: true,
      required: true,
      validate: {
        validator: (value) => value === true,
        message: "Recommendation actions must remain simulated."
      }
    }
  },
  { collection: "recommendations", timestamps: true }
);

recommendationSchema.index({ incidentId: 1, status: 1 });

export const Recommendation =
  mongoose.models.Recommendation ??
  mongoose.model("Recommendation", recommendationSchema);
export default Recommendation;
