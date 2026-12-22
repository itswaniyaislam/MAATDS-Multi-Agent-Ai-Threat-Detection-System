import mongoose from "mongoose";

const endpointSchema = new mongoose.Schema(
  {
    name: { type: String, required: true, unique: true, trim: true },
    host: { type: String, trim: true, sparse: true, unique: true },
    os: { type: String, trim: true },
    agentId: { type: String, trim: true },
    ip: { type: String, trim: true },
    status: {
      type: String,
      enum: ["active", "offline"],
      default: "active",
      required: true
    },
    lastSeenAt: { type: Date, default: null },
    source: { type: String, default: "wazuh" },
    metadata: { type: mongoose.Schema.Types.Mixed }
  },
  { collection: "endpoints", timestamps: true }
);

endpointSchema.index({ status: 1 });

export const Endpoint =
  mongoose.models.Endpoint ?? mongoose.model("Endpoint", endpointSchema);
export default Endpoint;
