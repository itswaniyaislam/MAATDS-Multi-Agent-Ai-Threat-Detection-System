import mongoose from "mongoose";
import { nextSequence } from "./counter.model.js";

const alertSchema = new mongoose.Schema(
  {
    id: { type: String, unique: true, trim: true },
    threat: { type: String, required: true, trim: true },
    ip: { type: String, trim: true },
    host: { type: String, trim: true },
    user: { type: String, trim: true },
    time: { type: Date, default: Date.now },
    eventIds: [{ type: mongoose.Schema.Types.ObjectId, ref: "Event" }],
    incidentId: { type: mongoose.Schema.Types.ObjectId, ref: "Incident" },
    endpoint: { type: mongoose.Schema.Types.ObjectId, ref: "Endpoint" },
    severity: {
      type: String,
      enum: ["Critical", "High", "Medium", "Low"],
      required: true
    },
    source: {
      type: String,
      enum: ["wazuh", "syslog", "cloudtrail", "simulator", "scanner"],
      default: "simulator",
      required: true
    },
    dedupeKey: { type: String, unique: true, sparse: true, select: false },
    status: {
      type: String,
      enum: ["Open", "Investigating", "Resolved"],
      default: "Open",
      required: true
    },
    ruleId: { type: String, trim: true },
    mitreTechnique: { type: String, trim: true }
  },
  { collection: "alerts", timestamps: true }
);

alertSchema.pre("validate", async function assignAlertId() {
  if (this.isNew && !this.id) {
    this.id = `ALT-${String(await nextSequence("alert")).padStart(3, "0")}`;
  }
});

export const Alert = mongoose.models.Alert ?? mongoose.model("Alert", alertSchema);
export default Alert;
