import mongoose from "mongoose";

const evidenceSchema = new mongoose.Schema(
  {
    incidentId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Incident",
      required: true
    },
    type: {
      type: String,
      enum: ["log", "file", "screenshot", "artifact", "note"],
      required: true
    },
    title: { type: String, trim: true },
    description: { type: String, default: "" },
    data: { type: mongoose.Schema.Types.Mixed },
    fileUrl: { type: String, trim: true },
    hash: { type: String, trim: true },
    collectedBy: { type: mongoose.Schema.Types.ObjectId, ref: "User" },
    collectedAt: { type: Date, default: Date.now, required: true }
  },
  { collection: "evidence", timestamps: true }
);

evidenceSchema.index({ incidentId: 1, collectedAt: -1 });

export const Evidence =
  mongoose.models.Evidence ?? mongoose.model("Evidence", evidenceSchema);
export default Evidence;
