export class LLMUnavailable extends Error {
  constructor(message = "LLM provider is unavailable.") {
    super(message);
    this.name = "LLMUnavailable";
  }
}
