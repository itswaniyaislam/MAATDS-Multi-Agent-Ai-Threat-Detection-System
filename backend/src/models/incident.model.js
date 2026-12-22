import mongoose from "mongoose";
import { nextSequence } from "./counter.model.js";

const incidentSchema = new mongoose.Schema(
  {
    id: { type: String, unique: true, trim: true },
    title: { type: String, required: true, trim: true },
    severity: {
      type: String,
      enum: ["Critical", "High", "Medium", "Low"],
      required: true
    },
    status: {
      type: String,
      enum: ["open", "investigating", "contained", "resolved", "closed"],
      default: "open",
      required: true
    },
    alertIds: [{ type: mongoose.Schema.Types.ObjectId, ref: "Alert" }],
    assets: { type: [String], default: [] },
    timeline: [
      { type: mongoose.Schema.Types.ObjectId, ref: "TimelineEntry" }
    ],
    summary: { type: String, default: "" },
    riskScore: { type: Number, min: 0, max: 100, default: 0 },
    riskFactors: { type: mongoose.Schema.Types.Mixed, default: {} },
    assignedTo: { type: mongoose.Schema.Types.ObjectId, ref: "User" },
    openedAt: { type: Date, default: Date.now, required: true },
    closedAt: { type: Date, default: null }
  },
  { collection: "incidents", timestamps: true }
);

incidentSchema.pre("validate", async function assignIncidentId() {
  if (this.isNew && !this.id) {
    this.id = `INC-${String(await nextSequence("incident")).padStart(3, "0")}`;
  }
});

export const Incident =
  mongoose.models.Incident ?? mongoose.model("Incident", incidentSchema);
export default Incident;
