import mongoose from "mongoose";

const wazuhCursorSchema = new mongoose.Schema(
  {
    _id: { type: String, required: true },
    searchAfter: { type: [mongoose.Schema.Types.Mixed], default: [] },
    index: { type: String, default: "wazuh-alerts-*" },
    updatedAt: { type: Date, default: Date.now }
  },
  { collection: "wazuh_cursors", versionKey: false }
);

const WazuhCursor =
  mongoose.models.WazuhCursor ??
  mongoose.model("WazuhCursor", wazuhCursorSchema);

export default WazuhCursor;
