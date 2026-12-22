import mongoose from "mongoose";

const timelineEntrySchema = new mongoose.Schema(
  {
    incidentId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Incident",
      required: true
    },
    type: { type: String, required: true, trim: true },
    description: { type: String, required: true, trim: true },
    actor: { type: String, trim: true },
    createdBy: { type: mongoose.Schema.Types.ObjectId, ref: "User" },
    metadata: { type: mongoose.Schema.Types.Mixed },
    timestamp: { type: Date, default: Date.now, required: true }
  },
  { collection: "timeline_entries", timestamps: true }
);

timelineEntrySchema.index({ incidentId: 1, timestamp: 1 });

export const TimelineEntry =
  mongoose.models.TimelineEntry ??
  mongoose.model("TimelineEntry", timelineEntrySchema);
export default TimelineEntry;
