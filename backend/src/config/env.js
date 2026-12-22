import "dotenv/config";
import { z } from "zod";

const developmentJwtSecret =
  "dev-only-change-this-secret-before-deploy-123456";

const envSchema = z
  .object({
    NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
    PORT: z.coerce.number().int().min(1).max(65535).default(4000),
    MONGO_URI: z
      .string()
      .min(1)
      .default("mongodb://root:example@127.0.0.1:27017/maatds?authSource=admin"),
    JWT_SECRET: z.string().min(32).default(developmentJwtSecret),
    JWT_EXPIRES_IN: z.string().min(1).default("8h"),
    SIGNUP_AUTO_APPROVE: z
      .enum(["true", "false"])
      .default("false")
      .transform((value) => value === "true"),
    CORS_ORIGINS: z.string().default("http://localhost:5173,http://127.0.0.1:5173")
      .transform((value) => value.split(",").map((origin) => origin.trim()).filter(Boolean)),
    SEED_ADMIN_EMAIL: z.string().default(""),
    SEED_ADMIN_PASSWORD: z.string().default(""),
    SEED_ANALYST_EMAIL: z.string().default(""),
    SEED_ANALYST_PASSWORD: z.string().default(""),
    SEED_VIEWER_EMAIL: z.string().default(""),
    SEED_VIEWER_PASSWORD: z.string().default(""),
    INGEST_API_KEY: z.string().default(""),
    LLM_PROVIDER: z.enum(["anthropic", "openai", "gemini", "none"]).default("none"),
    LLM_API_KEY: z.string().default(""),
    LLM_MODEL: z.string().default(""),
    WAZUH_MODE: z.enum(["mock", "live"]).default("mock"),
    WAZUH_API_URL: z.string().default(""),
    WAZUH_API_USER: z.string().default(""),
    WAZUH_API_PASS: z.string().default(""),
    WAZUH_INDEXER_URL: z.string().default(""),
    WAZUH_INDEXER_USER: z.string().default(""),
    WAZUH_INDEXER_PASS: z.string().default(""),
    SCAN_ALLOWLIST: z
      .string()
      .default("")
      .transform((value) =>
        value
          .split(",")
          .map((host) => host.trim())
          .filter(Boolean)
      ),
    TRUSTED_ADMIN_IPS: z.string().default("10.0.0.10,127.0.0.1")
      .transform((value) => value.split(",").map((ip) => ip.trim()).filter(Boolean)),
    WAZUH_POLL_ENABLED: z
      .enum(["true", "false"])
      .default("false")
      .transform((value) => value === "true"),
    WAZUH_ALLOW_SELF_SIGNED: z
      .enum(["true", "false"])
      .default("false")
      .transform((value) => value === "true"),
    WAZUH_POLL_TIMEOUT_MS: z.coerce.number().int().min(1000).max(120000).default(10000),
    SCANNER_MODE: z.enum(["mock", "live"]).default("mock"),
    NUCLEI_PATH: z.string().default("nuclei")
  })
  .superRefine((values, context) => {
    if (
      values.NODE_ENV === "production" &&
      values.JWT_SECRET === developmentJwtSecret
    ) {
      context.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["JWT_SECRET"],
        message: "Set a unique JWT_SECRET before running in production."
      });
    }
  });

const result = envSchema.safeParse(process.env);

if (!result.success) {
  const details = result.error.issues
    .map((issue) => `${issue.path.join(".")}: ${issue.message}`)
    .join("; ");
  throw new Error(`Invalid environment configuration: ${details}`);
}

export const env = result.data;
