import cors from "cors";
import express from "express";
import { rateLimit } from "express-rate-limit";
import helmet from "helmet";
import pinoHttp from "pino-http";
import { env } from "./config/env.js";
import { errorHandler, notFoundHandler } from "./middleware/errorHandler.js";
import healthRoutes from "./routes/health.routes.js";
import { logger } from "./utils/logger.js";
import authRoutes from "./routes/auth.routes.js";
import usersRoutes from "./routes/users.routes.js";
import ingestRoutes from "./routes/ingest.routes.js";
import simulateRoutes from "./routes/simulate.routes.js";
import alertRoutes from "./routes/alert.routes.js";
import dashboardRoutes from "./routes/dashboard.routes.js";
import threatsRoutes from "./routes/threats.routes.js";
import endpointRoutes from "./routes/endpoint.routes.js";
import logRoutes from "./routes/log.routes.js";
import incidentRoutes from "./routes/incident.routes.js";
import incidentReportRoutes from "./routes/incident-report.routes.js";
import recommendationRoutes from "./routes/recommendation.routes.js";
import scanRoutes from "./routes/scan.routes.js";
import vulnerabilityRoutes from "./routes/vulnerability.routes.js";
import reportRoutes from "./routes/report.routes.js";
import aiAgentRoutes from "./routes/ai-agent.routes.js";

const app = express();

app.disable("x-powered-by");
app.use(helmet());
app.use(cors({ origin: env.CORS_ORIGINS }));
app.use(express.json({ limit: "1mb" }));
app.use(express.text({ type: "text/plain", limit: "1mb" }));
app.use(pinoHttp({ logger }));
app.use(
  "/api",
  rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 300,
    standardHeaders: true,
    legacyHeaders: false,
    handler: (_req, res) => {
      res.status(429).json({
        error: {
          code: "RATE_LIMITED",
          message: "Too many requests. Please try again later."
        }
      });
    }
  })
);

app.use("/api/health", healthRoutes);
app.use("/api/auth", authRoutes);
app.use("/api/users", usersRoutes);
app.use("/api/ingest", ingestRoutes);
app.use("/api/simulate", simulateRoutes);
app.use("/api/dashboard", dashboardRoutes);
app.use("/api/alerts", alertRoutes);
app.use("/api/threats", threatsRoutes);
app.use("/api/endpoints", endpointRoutes);
app.use("/api/logs", logRoutes);
app.use("/api/incidents", incidentRoutes);
app.use("/api/incidents", incidentReportRoutes);
app.use("/api/recommendations", recommendationRoutes);
app.use("/api/scans", scanRoutes);
app.use("/api/vulnerabilities", vulnerabilityRoutes);
app.use("/api/reports", reportRoutes);
app.use("/api/ai-agents", aiAgentRoutes);
app.use(notFoundHandler);
app.use(errorHandler);

export default app;
