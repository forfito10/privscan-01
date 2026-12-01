// PrivScan agent — the agentic layer.
//
// Flow: scan(target) -> redacted report -> private store -> ask(report, q).
// The agent NEVER prints a raw secret value: every answer is computed from
// redacted metadata only, and every outbound string passes through
// assertNoRawSecrets() before it is returned.
//
// Questions it answers (rule-based, deterministic — no LLM, no hallucination):
//   "any critical?" / "is anything critical?" / "any secrets?"
//   "how many?" / "count"
//   "which files?" / "where?"
//   "is <aws|github|stripe|slack|jwt|private key> exposed?"
//   "worst?" / "summary" / "risk"
// Anything else gets a "don't know" answer that lists the questions it CAN
// answer — it never guesses.

import { promises as fs } from "node:fs";
import path from "node:path";
import { scanText, summarize, SEVERITY_RANK } from "./scanner.js";
import { saveReport } from "./store.js";

const SKIP_DIRS = new Set([".git", "node_modules", ".venv", "venv", "dist", "build", ".next", "target"]);
const MAX_FILE_BYTES = 1_000_000;
const TEXT_EXTS = new Set([
  ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".rb", ".go", ".rs", ".java",
  ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".env", ".sh", ".bash", ".txt",
  ".md", ".html", ".css", ".php", ".pl", ".ps1", ".tf", ".hcl", "",
]);

export class PrivScanAgent {
  constructor(store) {
    this.store = store;
  }

  async scan(targetPath) {
    const st = await fs.stat(targetPath);
    const files = st.isDirectory() ? await this._walk(targetPath) : [targetPath];
    const findings = [];
    let scannedFiles = 0;
    for (const file of files) {
      const rel = path.relative(path.resolve(targetPath), path.resolve(file)) || path.basename(file);
      try {
        const buf = await fs.readFile(file);
        if (buf.length > MAX_FILE_BYTES) continue;
        if (buf.includes(0)) continue; // binary
        scannedFiles++;
        findings.push(...scanText(buf.toString("utf8"), rel));
      } catch {
        // unreadable file: skip, don't fail the whole scan
      }
    }
    findings.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || a.file.localeCompare(b.file) || a.line - b.line);
    const report = {
      tool: "privscan",
      version: 1,
      target: path.resolve(targetPath),
      scannedAt: new Date().toISOString(),
      scannedFiles,
      summary: summarize(findings),
      findings,
    };
    const id = await saveReport(this.store, report);
    return { id, report };
  }

  async _walk(dir) {
    const out = [];
    const entries = await fs.readdir(dir, { withFileTypes: true });
    for (const e of entries) {
      if (e.isDirectory()) {
        if (!SKIP_DIRS.has(e.name) && !e.name.startsWith(".")) out.push(...await this._walk(path.join(dir, e.name)));
      } else if (e.isFile()) {
        if (TEXT_EXTS.has(path.extname(e.name).toLowerCase())) out.push(path.join(dir, e.name));
      }
    }
    return out;
  }

  // --- Q&A over a stored report. Raw secret values never appear here. ---
  ask(report, question) {
    const q = String(question || "").toLowerCase();
    const s = report.summary;
    const answer = this._answer(report, q);
    return assertNoRawSecrets(answer, report);
  }

  _answer(report, q) {
    const s = report.summary;
    if (/(any|is there|are there).*(critical|crit)/.test(q) || q.includes("any critical")) {
      return s.bySeverity.critical > 0
        ? `YES — ${s.bySeverity.critical} critical finding(s): ${this._ruleList(report, "critical")}. Rotate those credentials before anything else.`
        : "No critical findings in this report.";
    }
    if (/any (secret|leak|finding)/.test(q) || q === "any secrets?" || q.includes("anything exposed")) {
      return s.total === 0
        ? "No secrets found in this scan."
        : `YES — ${s.total} finding(s): ${s.bySeverity.critical} critical, ${s.bySeverity.high} high, ${s.bySeverity.medium} medium. Worst severity: ${s.worst}.`;
    }
    if (q.includes("how many") || q.includes("count")) {
      return `${s.total} finding(s) in this report (${s.bySeverity.critical} critical, ${s.bySeverity.high} high, ${s.bySeverity.medium} medium) across ${s.files.length} file(s).`;
    }
    if (q.includes("which file") || q.includes("where")) {
      return s.files.length === 0
        ? "No files had findings."
        : `Findings in: ${s.files.join(", ")}.`;
    }
    if (q.includes("worst") || q.includes("summary") || q.includes("risk")) {
      return s.total === 0
        ? "Clean — no secrets found."
        : `Risk: ${s.worst.toUpperCase()}. ${s.total} finding(s) — ${Object.entries(s.byRule).map(([r, n]) => `${n}× ${r}`).join(", ")}.`;
    }
    const typeMap = [
      ["aws", "aws-access-key"],
      ["github", "github-pat-classic"],
      ["stripe", "stripe-live-key"],
      ["slack", "slack-token"],
      ["jwt", "jwt"],
      ["private key", "private-key-pem"],
      ["telegram", "telegram-bot-token"],
      ["npm", "npm-token"],
      ["openai", "openai-key"],
    ];
    for (const [word, rule] of typeMap) {
      if (q.includes(word) && (q.includes("exposed") || q.includes("leak") || q.includes("found") || q.includes("any"))) {
        const n = s.byRule[rule] || 0;
        return n > 0
          ? `YES — ${n} ${word} credential(s) exposed in this report.`
          : `No ${word} credential found in this report.`;
      }
    }
    return (
      "I can't answer that from this report. I can answer: 'any critical?', " +
      "'how many?', 'which files?', 'worst?', or 'is <aws|github|stripe|slack|jwt|private key> exposed?' — all from redacted metadata, never raw values."
    );
  }

  _ruleList(report, severity) {
    const rules = [...new Set(report.findings.filter((f) => f.severity === severity).map((f) => f.label))];
    return rules.join("; ");
  }
}

// Defense in depth: the report body stores REDACTED values only, but if a
// raw value ever slipped into a report (bug, future rule), no answer may
// contain it. We can't know the raw values from the redacted report — so the
// guard instead rejects any answer containing a long unbroken token that
// looks like a credential shape. The scanner is the primary guarantee (tests
// prove raw values never enter a report); this is the backstop.
const CREDENTIAL_SHAPES = [
  /\bAKIA[0-9A-Z]{16}\b/,
  /\bghp_[A-Za-z0-9]{36,}\b/,
  /\bgithub_pat_[A-Za-z0-9_]{22,}\b/,
  /\bsk_live_[A-Za-z0-9]{16,}\b/,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/,
  /-----BEGIN (?:RSA |EC |OPENSSH |)PRIVATE KEY-----/,
];

export function assertNoRawSecrets(text, report) {
  for (const shape of CREDENTIAL_SHAPES) {
    if (shape.test(text)) {
      throw new Error("REFUSAL: answer contained a credential-shaped value; refusing to output.");
    }
  }
  return text;
}
