import mongoose from "mongoose";

const scanSchema = new mongoose.Schema(
  {
    host: { type: String, required: true, trim: true },
    status: {
      type: String,
      enum: ["queued", "running", "completed", "failed"],
      default: "queued",
      required: true
    },
    type: { type: String, default: "vulnerability", trim: true },
    initiatedBy: { type: mongoose.Schema.Types.ObjectId, ref: "User" },
    startedAt: { type: Date, default: null },
    completedAt: { type: Date, default: null },
    resultSummary: { type: String, default: "" },
    findings: { type: Number, min: 0, default: 0 }
  },
  { collection: "scans", timestamps: true }
);

scanSchema.index({ host: 1, createdAt: -1 });

export const Scan = mongoose.models.Scan ?? mongoose.model("Scan", scanSchema);
export default Scan;
