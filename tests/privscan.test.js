// PrivScan tests — node:test, no external deps.
// Run: npm test   (node --test tests/)
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { scanText, redact, summarize, isPlaceholder } from "../src/scanner.js";
import { LocalEncryptedStore, T3nKvStore } from "../src/store.js";
import { PrivScanAgent, assertNoRawSecrets } from "../src/agent.js";

// --- redaction ---
test("redact() never returns a full value of length >= 8", () => {
  for (const v of ["AKIAIOSFODNN7EXAMPLE", "ghp_abcdefghij1234567890abcdefghij123456", "Sup3rSecretDbPassw0rd!"]) {
    const r = redact(v);
    assert.ok(!r.includes(v), r);
    assert.equal(r.slice(0, 4), v.slice(0, 4));
    assert.equal(r.slice(-2), v.slice(-2));
    assert.ok(r.includes("•"), r);
  }
});

// --- scanner true positives ---
test("scanner finds AWS key, GitHub PAT, Stripe live key, Slack token, PEM block", () => {
  const text = [
    "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
    'token = "ghp_abcdefghij1234567890abcdefghij123456"',
    "STRIPE_KEY=sk_live_abcdefghij123456",
    "SLACK=xoxb-1234567890",
    "-----BEGIN RSA PRIVATE KEY-----",
  ].join("\n");
  const findings = scanText(text, "test.txt");
  const rules = new Set(findings.map((f) => f.rule));
  for (const want of ["aws-access-key", "github-pat-classic", "stripe-live-key", "slack-token", "private-key-pem"]) {
    assert.ok(rules.has(want), `missing rule ${want}; got ${[...rules]}`);
  }
  // severity: at least one critical
  assert.ok(findings.some((f) => f.severity === "critical"));
  // NO raw secret value may appear anywhere in the findings
  for (const raw of ["AKIAIOSFODNN7EXAMPLE", "ghp_abcdefghij1234567890abcdefghij123456", "sk_live_abcdefghij123456"]) {
    assert.ok(!JSON.stringify(findings).includes(raw), `raw secret leaked: ${raw}`);
  }
});

test("scanner finds generic assignments (password / api key / token)", () => {
  const findings = scanText('password = "Sup3rSecretDbPassw0rd!"\napi_key: "abcdef1234567890"\n', "a.env");
  assert.equal(findings.length, 2);
  assert.ok(findings.every((f) => f.rule === "generic-assignment"));
});

test("scanner finds JWT and Telegram token", () => {
  const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJVadQssw5c";
  const findings = scanText(`auth=${jwt}\nbot=123456789:AAFakeTelegramBotTokenFakeFakeFake12\n`, "b.txt");
  const rules = new Set(findings.map((f) => f.rule));
  assert.ok(rules.has("jwt"), [...rules].join());
  assert.ok(rules.has("telegram-bot-token"), [...rules].join());
});

// --- scanner true negatives ---
test("scanner ignores placeholders and clean text", () => {
  const text = [
    'DATABASE_PASSWORD=change-me',
    'API_KEY=your-api-key-here',
    'TOKEN=xxxxxxxx',
    'SECRET=example',
    'const PORT = process.env.PORT || 3000;',
    'AKIA is not a key, just a prefix mention',
  ].join("\n");
  assert.equal(scanText(text, "clean.txt").length, 0);
});

test("isPlaceholder catches docs/example values", () => {
  assert.ok(isPlaceholder("change-me"));
  assert.ok(isPlaceholder("your_api_key_here"));
  assert.ok(isPlaceholder("xxxxxxxx"));
  assert.ok(isPlaceholder("example"));
  assert.ok(!isPlaceholder("Sup3rSecretDbPassw0rd!"));
});

// --- summarize ---
test("summarize() counts severity and worst correctly", () => {
  const f = scanText("AKIAIOSFODNN7EXAMPLE\nxoxb-1234567890\n", "x");
  const s = summarize(f);
  assert.equal(s.total, 2);
  assert.equal(s.bySeverity.critical, 1);
  assert.equal(s.bySeverity.high, 1);
  assert.equal(s.worst, "critical");
  assert.deepEqual(s.files, ["x"]);
});

// --- local encrypted store ---
test("LocalEncryptedStore round-trips and ciphertext contains no secret", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "privscan-test-"));
  try {
    const store = new LocalEncryptedStore(dir);
    const report = {
      target: "/tmp/fake",
      scannedAt: "2026-12-01T12:00:00.000Z",
      scannedFiles: 1,
      summary: { total: 1, bySeverity: { critical: 1, high: 0, medium: 0 }, byRule: { "aws-access-key": 1 }, files: ["a"], worst: "critical" },
      findings: [{ rule: "aws-access-key", label: "AWS access key ID", severity: "critical", file: "a", line: 1, column: 1, redacted: "AKIA••••••••••••••LE", context: "AKIA••••••••••••••LE" }],
    };
    const id = await store.save(report);
    assert.ok(id.startsWith("rep_"));
    const back = await store.get(id);
    assert.equal(back.findings[0].redacted, "AKIA••••••••••••••LE");
    assert.equal(back.summary.total, 1);
    const rawFile = await readFile(path.join(dir, "reports", `${id}.json`), "utf8");
    assert.ok(!rawFile.includes("AKIA"), "ciphertext/plaintext leak in stored file");
    const items = await store.list();
    assert.equal(items.length, 1);
    assert.equal(items[0].id, id);
    await store.remove(id);
    assert.equal((await store.list()).length, 0);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// --- T3N store key gate ---
test("T3nKvStore throws a clear error without T3N_API_KEY", () => {
  const saved = process.env.T3N_API_KEY;
  delete process.env.T3N_API_KEY;
  try {
    assert.throws(() => new T3nKvStore(""), /T3N_API_KEY is not set/);
  } finally {
    if (saved) process.env.T3N_API_KEY = saved;
  }
});

// --- agent end-to-end on fixtures ---
test("agent scans fixtures: leaky finds secrets, clean finds none, placeholders find none", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "privscan-agent-"));
  try {
    const store = new LocalEncryptedStore(dir);
    const agent = new PrivScanAgent(store);
    const root = path.resolve("fixtures");

    const leaky = await agent.scan(path.join(root, "leaky-app"));
    assert.ok(leaky.report.summary.total >= 6, `expected >=6 findings, got ${leaky.report.summary.total}`);
    assert.equal(leaky.report.summary.bySeverity.critical >= 3, true);
    assert.equal(leaky.report.summary.worst, "critical");
    // raw fixture values must not appear in the stored report JSON
    const stored = await store.get(leaky.id);
    const blob = JSON.stringify(stored);
    for (const raw of ["AKIAIOSFODNN7EXAMPLE", "ghp_FaKeToKenFaKeToKenFaKeToKenFaKe123456", "sk_live_FaKeStRiPeKeY1234", "xoxb-1234567890", "Sup3rSecretDbPassw0rd!"]) {
      assert.ok(!blob.includes(raw), `raw value leaked into report: ${raw}`);
    }

    const clean = await agent.scan(path.join(root, "clean-app"));
    assert.equal(clean.report.summary.total, 0);

    const placeholders = await agent.scan(path.join(root, "placeholders.env"));
    assert.equal(placeholders.report.summary.total, 0);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// --- agent Q&A ---
test("agent.ask answers from redacted metadata and never leaks raw values", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "privscan-ask-"));
  try {
    const store = new LocalEncryptedStore(dir);
    const agent = new PrivScanAgent(store);
    const { report } = await agent.scan(path.resolve("fixtures", "leaky-app"));
    const answers = [
      agent.ask(report, "any critical?"),
      agent.ask(report, "how many?"),
      agent.ask(report, "which files?"),
      agent.ask(report, "is aws exposed?"),
      agent.ask(report, "is stripe exposed?"),
      agent.ask(report, "worst?"),
      agent.ask(report, "is slack exposed?"),
      agent.ask(report, "what is the meaning of life?"),
    ];
    assert.match(answers[0], /YES/);
    assert.match(answers[3], /YES/);
    assert.match(answers[4], /YES/);
    assert.match(answers[6], /YES/);
    assert.match(answers[7], /can't answer/);
    for (const a of answers) assertNoRawSecrets(a, report);
    const blob = answers.join("\n");
    for (const raw of ["AKIAIOSFODNN7EXAMPLE", "ghp_FaKeToKenFaKeToKenFaKeToKenFaKe123456", "sk_live_FaKeStRiPeKeY1234"]) {
      assert.ok(!blob.includes(raw), `raw value leaked into answer: ${raw}`);
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
