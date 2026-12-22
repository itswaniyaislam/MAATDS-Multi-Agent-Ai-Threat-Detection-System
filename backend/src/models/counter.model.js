import mongoose from "mongoose";

const counterSchema = new mongoose.Schema(
  {
    _id: { type: String, required: true },
    value: { type: Number, required: true }
  },
  { collection: "counters", versionKey: false }
);

const Counter =
  mongoose.models.Counter ?? mongoose.model("Counter", counterSchema);

export async function nextSequence(name) {
  const counter = await Counter.findOneAndUpdate(
    { _id: name },
    { $inc: { value: 1 } },
    { upsert: true, new: true }
  );

  if (!counter) {
    throw new Error(`Could not allocate the ${name} identifier sequence.`);
  }

  return counter.value;
}

export default Counter;
