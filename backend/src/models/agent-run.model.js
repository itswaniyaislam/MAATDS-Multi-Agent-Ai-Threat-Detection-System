import mongoose from "mongoose";

const agentRunSchema = new mongoose.Schema(
  {
    agent: { type: String, required: true, trim: true },
    inputSnapshotHash: {
      type: String,
      required: true,
      match: /^[a-f\d]{64}$/i
    },
    output: { type: mongoose.Schema.Types.Mixed, required: true },
    source: { type: String, enum: ["rules", "llm"], required: true },
    latencyMs: { type: Number, min: 0, required: true },
    error: { type: String, default: null },
    alertId: { type: mongoose.Schema.Types.ObjectId, ref: "Alert" },
    incidentId: { type: mongoose.Schema.Types.ObjectId, ref: "Incident" }
  },
  { collection: "agent_runs", timestamps: true }
);

agentRunSchema.index({ incidentId: 1, createdAt: -1 });
agentRunSchema.index({ agent: 1, createdAt: -1 });
agentRunSchema.index({ alertId: 1, agent: 1 });

export const AgentRun =
  mongoose.models.AgentRun ?? mongoose.model("AgentRun", agentRunSchema);
export default AgentRun;
