import { env } from "../../backend/src/config/env.js";
import { LLMUnavailable } from "./errors.js";
import { maskSensitive } from "./masking.js";

function providerModel() {
  if (env.LLM_MODEL) return env.LLM_MODEL;
  if (env.LLM_PROVIDER === "anthropic") return "claude-3-5-haiku-latest";
  if (env.LLM_PROVIDER === "openai") return "gpt-4o-mini";
  return "gemini-2.0-flash";
}

async function postJson(url, headers, body) {
  const response = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(12_000)
  });
  if (!response.ok) {
    throw new LLMUnavailable(`LLM provider returned HTTP ${response.status}.`);
  }
  return response.json();
}

async function requestProvider(system, prompt) {
  const model = providerModel();
  if (env.LLM_PROVIDER === "anthropic") {
    const result = await postJson(
      "https://api.anthropic.com/v1/messages",
      {
        "x-api-key": env.LLM_API_KEY,
        "anthropic-version": "2023-06-01"
      },
      {
        model,
        max_tokens: 1200,
        system,
        messages: [{ role: "user", content: prompt }]
      }
    );
    return result.content?.find((item) => item.type === "text")?.text;
  }

  if (env.LLM_PROVIDER === "openai") {
    const result = await postJson(
      "https://api.openai.com/v1/chat/completions",
      { authorization: `Bearer ${env.LLM_API_KEY}` },
      {
        model,
        temperature: 0,
        response_format: { type: "json_object" },
        messages: [
          { role: "system", content: system },
          { role: "user", content: prompt }
        ]
      }
    );
    return result.choices?.[0]?.message?.content;
  }

  if (env.LLM_PROVIDER === "gemini") {
    const result = await postJson(
      `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(
        model
      )}:generateContent?key=${encodeURIComponent(env.LLM_API_KEY)}`,
      {},
      {
        systemInstruction: { parts: [{ text: system }] },
        contents: [{ role: "user", parts: [{ text: prompt }] },
        ],
        generationConfig: { responseMimeType: "application/json", temperature: 0 }
      }
    );
    return result.candidates?.[0]?.content?.parts?.[0]?.text;
  }

  throw new LLMUnavailable("LLM_PROVIDER is set to none.");
}

export async function complete({ system, prompt, schema }) {
  if (env.LLM_PROVIDER === "none" || !env.LLM_API_KEY) {
    throw new LLMUnavailable("No configured LLM provider or API key.");
  }

  let lastError;
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      const output = await requestProvider(
        maskSensitive(system),
        maskSensitive(prompt)
      );
      if (typeof output !== "string") {
        throw new LLMUnavailable("LLM provider returned no text.");
      }
      return schema.parse(JSON.parse(output));
    } catch (error) {
      lastError =
        error instanceof LLMUnavailable
          ? error
          : new LLMUnavailable("LLM response timed out or was invalid.");
    }
  }
  throw lastError;
}

export default { complete };
