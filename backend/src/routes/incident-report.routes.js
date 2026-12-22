import { Router } from "express";
import PDFDocument from "pdfkit";
import { z } from "zod";
import { requireAuth } from "../middleware/auth.js";
import { validate } from "../middleware/validate.js";
import { AgentRun, Evidence, Recommendation, TimelineEntry } from "../models/index.js";
import { findIncident } from "../services/incidentService.js";

const router = Router();

function escapeHtml(value = "") {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

async function buildReport(incident) {
  const [timeline, evidence, recommendations, agentRuns] = await Promise.all([
    TimelineEntry.find({ incidentId: incident._id }).sort({ timestamp: 1 }).lean(),
    Evidence.find({ incidentId: incident._id }).sort({ collectedAt: 1 }).lean(),
    Recommendation.find({ incidentId: incident._id }).sort({ createdAt: 1 }).lean(),
    AgentRun.find({ incidentId: incident._id }).sort({ createdAt: 1 }).lean()
  ]);
  return {
    title: incident.title,
    incidentId: incident.id,
    severity: incident.severity,
    status: incident.status,
    riskScore: incident.riskScore,
    riskFactors: incident.riskFactors,
    responseTimeMs: incident.closedAt
      ? Math.max(0, incident.closedAt.getTime() - incident.openedAt.getTime())
      : ["resolved", "closed"].includes(incident.status)
        ? Math.max(0, incident.updatedAt.getTime() - incident.openedAt.getTime())
        : null,
    summary: incident.summary,
    timeline,
    evidence,
    agentFindings: agentRuns.map((run) => ({
      agent: run.agent,
      source: run.source,
      output: run.output,
      createdAt: run.createdAt
    })),
    recommendations: recommendations.map((item) => ({
      action: item.action,
      target: item.target,
      rationale: item.rationale,
      status: item.status,
      decisionComment: item.decisionComment
    })),
    disclaimer: "AI-assisted, analyst-reviewed"
  };
}

router.get(
  "/:id/report",
  requireAuth,
  validate(
    z.object({ id: z.string().regex(/^(?:[a-f\d]{24}|INC-\d{3,})$/i) }),
    "params"
  ),
  validate(z.object({ format: z.enum(["json", "html", "pdf"]).default("json") }), "query"),
  async (req, res, next) => {
    try {
      const incident = await findIncident(req.params.id);
      if (!incident) {
        return res.status(404).json({
          error: { code: "INCIDENT_NOT_FOUND", message: "Incident not found." }
        });
      }
      const report = await buildReport(incident);

      if (req.validatedQuery.format === "html") {
        const riskFactors = Object.entries(report.riskFactors || {})
          .map(
            ([name, value]) =>
              `<li>${escapeHtml(name)}: ${escapeHtml(value)}</li>`
          )
          .join("");
        const evidence = report.evidence
          .map(
            (item) =>
              `<li><strong>${escapeHtml(item.title)}</strong>: ${escapeHtml(
                item.description
              )}</li>`
          )
          .join("");
        const findings = report.agentFindings
          .map(
            (item) =>
              `<li>${escapeHtml(item.agent)} (${escapeHtml(
                item.source
              )}): ${escapeHtml(JSON.stringify(item.output))}</li>`
          )
          .join("");
        const recommendations = report.recommendations
          .map(
            (item) =>
              `<li>${escapeHtml(item.action)} ${escapeHtml(
                item.target
              )} — ${escapeHtml(item.status)}: ${escapeHtml(item.rationale)}</li>`
          )
          .join("");
        const html = `<!doctype html><html><head><meta charset="utf-8"><title>${escapeHtml(
          report.title
        )}</title></head><body><h1>${escapeHtml(report.title)}</h1><p>${escapeHtml(
          report.incidentId
        )} — ${escapeHtml(report.status)} — ${escapeHtml(
          report.severity
        )}</p><p>Risk score: ${report.riskScore}/100</p><p>${escapeHtml(
          report.summary
        )}</p><p>Response time: ${
          report.responseTimeMs === null
            ? "Pending"
            : `${report.responseTimeMs} ms`
        }</p><h2>Risk factors</h2><ul>${riskFactors}</ul><h2>Timeline</h2><ul>${report.timeline
          .map(
            (item) =>
              `<li>${escapeHtml(item.timestamp)} — ${escapeHtml(item.description)}</li>`
          )
          .join("")}</ul><h2>Evidence</h2><ul>${evidence}</ul><h2>Agent findings</h2><ul>${findings}</ul><h2>Recommendations</h2><ul>${recommendations}</ul><p>${report.disclaimer}</p></body></html>`;
        return res.type("html").send(html);
      }

      if (req.validatedQuery.format === "pdf") {
        const document = new PDFDocument({ margin: 48 });
        const chunks = [];
        document.on("data", (chunk) => chunks.push(chunk));
        const completed = new Promise((resolve, reject) => {
          document.on("end", resolve);
          document.on("error", reject);
        });
        document.fontSize(20).text(report.title);
        document.moveDown().fontSize(11).text(`Incident: ${report.incidentId}`);
        document.text(`Status: ${report.status} | Severity: ${report.severity}`);
        document.text(`Risk score: ${report.riskScore}/100`);
        document.moveDown().text(report.summary);
        document
          .moveDown()
          .text(
            `Response time: ${
              report.responseTimeMs === null
                ? "Pending"
                : `${report.responseTimeMs} ms`
            }`
          );
        document.moveDown().fontSize(14).text("Risk factors");
        Object.entries(report.riskFactors || {}).forEach(([name, value]) => {
          document.fontSize(10).text(`${name}: ${value}`);
        });
        document.moveDown().fontSize(14).text("Timeline");
        report.timeline.forEach((item) => {
          document.fontSize(10).text(`${item.timestamp.toISOString()} — ${item.description}`);
        });
        document.moveDown().fontSize(14).text("Evidence");
        report.evidence.forEach((item) => {
          document
            .fontSize(10)
            .text(`${item.title}: ${item.description}`);
        });
        document.moveDown().fontSize(14).text("Agent findings");
        report.agentFindings.forEach((item) => {
          document
            .fontSize(10)
            .text(`${item.agent} (${item.source}): ${JSON.stringify(item.output)}`);
        });
        document.moveDown().fontSize(14).text("Recommendations");
        report.recommendations.forEach((item) => {
          document
            .fontSize(10)
            .text(
              `${item.action} ${item.target} (${item.status}): ${item.rationale}`
            );
        });
        document.moveDown().fontSize(9).text(report.disclaimer);
        document.end();
        await completed;
        res.type("application/pdf").send(Buffer.concat(chunks));
        return;
      }

      return res.json({ report });
    } catch (error) {
      return next(error);
    }
  }
);

export default router;
