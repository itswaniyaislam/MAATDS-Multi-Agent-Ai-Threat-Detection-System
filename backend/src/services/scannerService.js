import { execFile as execFileCallback } from "node:child_process";
import { promisify } from "node:util";
import { existsSync } from "node:fs";
import { delimiter, join } from "node:path";
import { env } from "../config/env.js";
import { Alert, Scan, Vulnerability } from "../models/index.js";

const execFile = promisify(execFileCallback);
const targetPattern = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,252}$/;

const mockFindings = [
  {
    cve: "CVE-2021-44228",
    title: "Apache Log4j remote code execution exposure",
    severity: "Critical",
    cvss: 10,
    description: "A vulnerable Log4j version was detected in the mock scan."
  },
  {
    cve: "CVE-2023-44487",
    title: "HTTP/2 rapid reset denial of service",
    severity: "High",
    cvss: 7.5,
    description: "An HTTP/2 endpoint may be affected by rapid reset."
  },
  {
    cve: "CVE-2022-0001",
    title: "Outdated software version detected",
    severity: "Medium",
    cvss: 5.3,
    description: "A version update is recommended."
  }
];

export function isAllowedTarget(target) {
  return (
    typeof target === "string" &&
    targetPattern.test(target) &&
    env.SCAN_ALLOWLIST.includes(target)
  );
}

function findNucleiBinary(binary) {
  if (binary.includes("/") || binary.includes("\\")) return existsSync(binary);
  const suffix = process.platform === "win32" ? ".exe" : "";
  return (process.env.PATH || "")
    .split(delimiter)
    .some((directory) => existsSync(join(directory, `${binary}${suffix}`)));
}

async function runNuclei(target) {
  if (!findNucleiBinary(env.NUCLEI_PATH)) {
    const error = new Error("Nuclei is not installed or NUCLEI_PATH is invalid.");
    error.statusCode = 503;
    error.code = "SCANNER_UNAVAILABLE";
    throw error;
  }
  const { stdout } = await execFile(
    env.NUCLEI_PATH,
    ["-u", target, "-json"],
    { timeout: 30_000, maxBuffer: 2 * 1024 * 1024, windowsHide: true }
  );
  return stdout
    .split(/\r?\n/)
    .filter(Boolean)
    .map((line) => JSON.parse(line))
    .map((finding) => {
      const cveIds = finding.info?.classification?.["cve-id"];
      const severityName = String(finding.info?.severity || "low").toLowerCase();
      return {
        cve: Array.isArray(cveIds) ? cveIds[0] : cveIds || finding["template-id"],
        title: finding.info?.name || finding["template-id"] || "Nuclei finding",
        severity:
          severityName === "info" || severityName === "informational"
            ? "Informational"
            : capitalize(severityName),
        cvss: Number(finding.info?.classification?.["cvss-score"]) || undefined,
        description: finding.info?.description || "",
        references: finding.info?.reference || []
      };
    });
}

function capitalize(value) {
  const lower = String(value).toLowerCase();
  return lower.charAt(0).toUpperCase() + lower.slice(1);
}

async function createFinding(scan, target, finding) {
  const vulnerability = await Vulnerability.create({
    scanId: scan._id,
    host: target,
    ...finding
  });
  if (["Critical", "High"].includes(vulnerability.severity)) {
    await Alert.create({
      threat: vulnerability.title,
      ip: target,
      time: new Date(),
      severity: vulnerability.severity,
      status: "Open",
      source: "scanner",
      ruleId: vulnerability.cve
    });
  }
  return vulnerability;
}

export async function scanTarget(target, userId) {
  if (!isAllowedTarget(target)) {
    const error = new Error("Scan target is not in SCAN_ALLOWLIST.");
    error.statusCode = 403;
    error.code = "SCAN_TARGET_NOT_ALLOWED";
    throw error;
  }

  const scan = await Scan.create({
    host: target,
    status: "running",
    type: "vulnerability",
    initiatedBy: userId,
    startedAt: new Date()
  });
  try {
    const findings =
      env.SCANNER_MODE === "live"
        ? await runNuclei(target)
        : mockFindings.map((item) => ({ ...item }));
    const saved = [];
    for (const finding of findings) {
      saved.push(await createFinding(scan, target, finding));
    }
    scan.status = "completed";
    scan.completedAt = new Date();
    scan.findings = saved.length;
    scan.resultSummary = `${saved.length} finding(s)`;
    await scan.save();
    return { scan, vulnerabilities: saved };
  } catch (error) {
    scan.status = "failed";
    scan.completedAt = new Date();
    scan.resultSummary = error.message;
    await scan.save();
    throw error;
  }
}
