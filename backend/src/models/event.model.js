import mongoose from "mongoose";

const ruleSchema = new mongoose.Schema(
  {
    id: { type: String, trim: true },
    description: { type: String, trim: true },
    level: { type: Number, min: 0, max: 15 },
    groups: { type: [String], default: [] }
  },
  { _id: false }
);

const eventSchema = new mongoose.Schema(
  {
    eventId: { type: String, required: true, unique: true, trim: true },
    timestamp: { type: Date, required: true },
    source: {
      type: String,
      enum: ["wazuh", "syslog", "cloudtrail", "simulator"],
      required: true
    },
    category: {
      type: String,
      enum: ["auth", "network", "web", "system", "cloud"],
      required: true
    },
    action: { type: String, trim: true },
    outcome: {
      type: String,
      enum: ["success", "failure", "unknown"],
      default: "unknown"
    },
    severity: { type: Number, min: 0, max: 15, required: true },
    srcIp: { type: String, trim: true },
    dstIp: { type: String, trim: true },
    port: { type: Number, min: 0, max: 65535 },
    host: { type: String, trim: true },
    agentId: { type: String, trim: true },
    user: { type: String, trim: true },
    message: { type: String },
    rule: { type: ruleSchema, default: () => ({}) },
    tags: { type: [String], default: [] },
    raw: { type: mongoose.Schema.Types.Mixed }
  },
  { collection: "events", timestamps: true }
);

eventSchema.index({ timestamp: -1 });
eventSchema.index({ srcIp: 1 });
eventSchema.index({ host: 1 });
eventSchema.index({ user: 1 });
eventSchema.index({ source: 1 });

export const Event = mongoose.models.Event ?? mongoose.model("Event", eventSchema);
export default Event;
