import mongoose from "mongoose";
import { Incident, TimelineEntry } from "../models/index.js";

export async function findIncident(id) {
  if (/^[a-f\d]{24}$/i.test(id)) return Incident.findById(id);
  return Incident.findOne({ id });
}

export async function appendTimeline(incidentId, entry) {
  const timelineEntry = await TimelineEntry.create({
    incidentId,
    ...entry,
    createdBy: entry.createdBy
      ? new mongoose.Types.ObjectId(entry.createdBy)
      : undefined
  });
  await Incident.updateOne(
    { _id: incidentId },
    { $push: { timeline: timelineEntry._id } }
  );
  return timelineEntry;
}
