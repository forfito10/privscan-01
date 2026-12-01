// PrivScan scanner — deterministic secret-leak detection.
// Pure functions, no network, no LLM. Every finding carries only a REDACTED
// value: the raw secret never leaves this module in a report object.
//
// Rules are deliberately conservative: a finding must match a known token
// shape (provider prefix / structure) or a `key = value` assignment with a
// non-placeholder value. Pure high-entropy heuristics are NOT used, because
// they drown real findings in false positives.

export const RULES = [
  {
    id: "aws-access-key",
    label: "AWS access key ID",
    severity: "critical",
    pattern: /\bAKIA[0-9A-Z]{16}\b/g,
  },
  {
    id: "github-pat-classic",
    label: "GitHub classic personal access token",
    severity: "critical",
    pattern: /\bghp_[A-Za-z0-9]{36,}\b/g,
  },
  {
    id: "github-pat-finegrained",
    label: "GitHub fine-grained personal access token",
    severity: "critical",
    pattern: /\bgithub_pat_[A-Za-z0-9_]{22,}\b/g,
  },
  {
    id: "github-oauth-token",
    label: "GitHub OAuth token",
    severity: "critical",
    pattern: /\bgho_[A-Za-z0-9]{36,}\b/g,
  },
  {
    id: "stripe-live-key",
    label: "Stripe live secret key",
    severity: "critical",
    pattern: /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/g,
  },
  {
    id: "slack-token",
    label: "Slack token",
    severity: "high",
    pattern: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
  },
  {
    id: "npm-token",
    label: "npm access token",
    severity: "high",
    pattern: /\bnpm_[A-Za-z0-9]{36}\b/g,
  },
  {
    id: "telegram-bot-token",
    label: "Telegram bot token",
    severity: "high",
    pattern: /\b[0-9]{8,10}:[A-Za-z0-9_-]{35,}\b/g,
  },
  {
    id: "jwt",
    label: "JSON Web Token",
    severity: "high",
    pattern: /\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g,
  },
  {
    id: "openai-key",
    label: "OpenAI API key",
    severity: "high",
    pattern: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g,
  },
  {
    id: "private-key-pem",
    label: "PEM private key block",
    severity: "critical",
    pattern: /-----BEGIN (?:RSA |EC |OPENSSH |)PRIVATE KEY-----/g,
  },
  {
    id: "generic-assignment",
    label: "Secret-looking assignment (password / api key / token / secret)",
    severity: "medium",
    // key = value, value at least 8 chars, not a placeholder. No leading \b:
    // real keys are usually UPPER_SNAKE (DATABASE_PASSWORD) where the
    // keyword is preceded by `_`, which is a word character.
    pattern:
      /(password|passwd|secret|api[_-]?key|apikey|auth[_-]?token|access[_-]?token|private[_-]?key)\s*[:=]\s*["']?([^\s"'#;,]{8,})["']?/gi,
  },
];

// Values that look like secrets but are placeholders / examples / docs.
const PLACEHOLDER = /^(xxx+|your[-_].*|change[-_]?me|example|test|dummy|placeholder|todo|none|null|undefined|password123|12345678)$/i;

export function isPlaceholder(value) {
  return PLACEHOLDER.test(value) || /^(.)\1{7,}$/.test(value);
}

/** Redact a secret value: keep first 4 + last 2 chars, mask the middle.
 *  Short values: keep first 2, mask the rest. Never returns the full value
 *  for anything of length >= 8. */
export function redact(value) {
  if (typeof value !== "string") return "[redacted]";
  if (value.length <= 4) return "•".repeat(value.length);
  if (value.length < 8) return value.slice(0, 2) + "•".repeat(value.length - 2);
  return value.slice(0, 4) + "•".repeat(value.length - 6) + value.slice(-2);
}

/**
 * Scan one text blob. Returns findings with REDACTED values only.
 * Each finding: { rule, label, severity, line, column, redacted, context }
 * `context` is the matched line with the secret value replaced by its redaction.
 */
export function scanText(text, sourceName = "<input>") {
  const findings = [];
  const lines = String(text).split(/\r?\n/);
  // Lines already flagged by a specific provider rule: the generic
  // assignment rule must not double-count them (e.g. GITHUB_TOKEN = "ghp_…"
  // is one finding, not two).
  const flaggedLines = new Set();
  const specificRules = RULES.filter((r) => r.id !== "generic-assignment");
  const genericRule = RULES.find((r) => r.id === "generic-assignment");

  const runRule = (rule) => {
    const re = new RegExp(rule.pattern.source, rule.pattern.flags);
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (line.length > 2000) continue; // skip minified blobs
      let m;
      while ((m = re.exec(line)) !== null) {
        // generic-assignment rule: the secret is capture group 2
        const raw = rule.id === "generic-assignment" ? m[2] : m[0];
        if (rule.id === "generic-assignment" && isPlaceholder(raw)) continue;
        const redacted = rule.id === "private-key-pem" ? "[PEM PRIVATE KEY BLOCK]" : redact(raw);
        findings.push({
          rule: rule.id,
          label: rule.label,
          severity: rule.severity,
          file: sourceName,
          line: i + 1,
          column: m.index + 1,
          redacted,
          // context line with the raw value masked out
          context: line.replace(raw, redacted).slice(0, 200),
        });
        flaggedLines.add(i);
        // PEM rule: one finding per block, avoid re-matching the same line
        if (rule.id === "private-key-pem") break;
        if (m[0].length === 0) re.lastIndex++;
      }
    }
  };

  for (const rule of specificRules) runRule(rule);
  // Generic rule runs last and skips lines a specific rule already flagged.
  if (genericRule) {
    const re = new RegExp(genericRule.pattern.source, genericRule.pattern.flags);
    for (let i = 0; i < lines.length; i++) {
      if (flaggedLines.has(i)) continue;
      const line = lines[i];
      if (line.length > 2000) continue;
      let m;
      while ((m = re.exec(line)) !== null) {
        const raw = m[2];
        if (isPlaceholder(raw)) continue;
        findings.push({
          rule: genericRule.id,
          label: genericRule.label,
          severity: genericRule.severity,
          file: sourceName,
          line: i + 1,
          column: m.index + 1,
          redacted: redact(raw),
          context: line.replace(raw, redact(raw)).slice(0, 200),
        });
        if (m[0].length === 0) re.lastIndex++;
      }
    }
  }
  return dedupe(findings);
}

function dedupe(findings) {
  const seen = new Set();
  return findings.filter((f) => {
    const k = `${f.rule}|${f.file}|${f.line}|${f.redacted}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

export const SEVERITY_RANK = { critical: 3, high: 2, medium: 1 };

export function summarize(findings) {
  const bySeverity = { critical: 0, high: 0, medium: 0 };
  const byRule = {};
  const files = new Set();
  for (const f of findings) {
    bySeverity[f.severity]++;
    byRule[f.rule] = (byRule[f.rule] || 0) + 1;
    files.add(f.file);
  }
  const worst =
    findings.length === 0
      ? "clean"
      : findings.some((f) => f.severity === "critical")
        ? "critical"
        : findings.some((f) => f.severity === "high")
          ? "high"
          : "medium";
  return { total: findings.length, bySeverity, byRule, files: [...files], worst };
}
