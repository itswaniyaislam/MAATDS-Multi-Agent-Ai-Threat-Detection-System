import { Event } from "../../models/index.js";
import { createFromEvent } from "../alertService.js";
import { normalizedEventSchema } from "./normalize.js";

export async function saveNormalizedEvent(input) {
  const normalized = normalizedEventSchema.parse(input);
  const event = await Event.create(normalized);
  const alert = await createFromEvent(event);
  return { event, alert };
}

export async function saveNormalizedEvents(inputs) {
  const results = [];
  for (const input of inputs) {
    results.push(await saveNormalizedEvent(input));
  }
  return results;
}
