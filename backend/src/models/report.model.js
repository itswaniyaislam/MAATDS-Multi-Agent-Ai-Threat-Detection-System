import mongoose from "mongoose";

const reportSchema = new mongoose.Schema(
  {
    incidentId: { type: mongoose.Schema.Types.ObjectId, ref: "Incident" },
    generatedBy: { type: mongoose.Schema.Types.ObjectId, ref: "User" },
    format: {
      type: String,
      enum: ["json", "html", "pdf"],
      default: "json",
      required: true
    },
    status: {
      type: String,
      enum: ["queued", "generating", "completed", "failed"],
      default: "queued",
      required: true
    },
    content: { type: mongoose.Schema.Types.Mixed },
    filePath: { type: String, trim: true },
    generatedAt: { type: Date, default: null }
  },
  { collection: "reports", timestamps: true }
);

reportSchema.index({ incidentId: 1, createdAt: -1 });

export const Report =
  mongoose.models.Report ?? mongoose.model("Report", reportSchema);
export default Report;
