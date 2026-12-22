import { describe, expect, it } from "vitest";
import { maskSensitive } from "./masking.js";

describe("LLM input masking", () => {
  it("redacts emails, assigned credentials, and JWTs", () => {
    const masked = maskSensitive(
      'user=analyst@example.test password="secret123" token=eyJabc.def.ghi'
    );

    expect(masked).not.toContain("analyst@example.test");
    expect(masked).not.toContain("secret123");
    expect(masked).not.toContain("eyJabc");
  });
});
