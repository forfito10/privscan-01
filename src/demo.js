// Scripted demo: scan the leaky fixture, store the report, ask questions.
// All fixture values are FAKE. Run: node src/cli.js demo
import path from "node:path";
import { fileURLToPath } from "node:url";
import { PrivScanAgent } from "./agent.js";
import { LocalEncryptedStore } from "./store.js";

const root = path.dirname(fileURLToPath(import.meta.url));
const workspace = path.join(root, "..");

export async function runDemo() {
  const store = new LocalEncryptedStore(path.join(workspace, "data"));
  const agent = new PrivScanAgent(store);

  console.log("== PrivScan demo — private secret-leak scanner on Terminal 3 ==\n");
  console.log("[1] Scanning fixtures/leaky-app (fake secrets) ...");
  const { id, report } = await agent.scan(path.join(workspace, "fixtures", "leaky-app"));
  console.log(`    report ${id} stored (AES-256-GCM, local fallback store)`);
  const s = report.summary;
  console.log(`    ${s.total} findings — ${s.bySeverity.critical} critical, ${s.bySeverity.high} high, ${s.bySeverity.medium} medium\n`);

  console.log("[2] Redacted findings (raw secrets never shown):");
  for (const f of report.findings) {
    console.log(`    [${f.severity}] ${f.label} — ${f.file}:${f.line} — ${f.redacted}`);
  }
  console.log();

  console.log("[3] Ask the agent (answers from redacted metadata only):");
  for (const q of ["any critical?", "how many?", "is aws exposed?", "is stripe exposed?", "worst?"]) {
    console.log(`    Q: ${q}`);
    console.log(`    A: ${agent.ask(report, q)}`);
  }
  console.log();
  console.log("[4] On Terminal 3, the same report would live in a private tenant KV");
  console.log("    map (privscan-reports), namespaced under your own did:t3n:... —");
  console.log("    no other tenant can read it. That needs T3N_API_KEY;");
  console.log("    run `node src/cli.js t3n-check` to verify the connection path.");
  console.log(`\nDemo done. Report id: ${id}`);
}

if (process.argv[1] && path.resolve(process.argv[1]).endsWith("demo.js")) {
  runDemo().catch((err) => {
    console.error(`error: ${err.message}`);
    process.exit(1);
  });
}
