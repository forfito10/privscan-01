#!/usr/bin/env node
// PrivScan CLI — private secret-leak scanner agent on Terminal 3.
//
//   privscan scan <path> [--store local|t3n]   scan a file/dir, store report (redacted)
//   privscan list [--store local|t3n]           list stored reports (metadata only)
//   privscan show <id> [--store local|t3n]     show one report (redacted findings)
//   privscan ask <id> <question>               ask the agent about a report
//   privscan t3n-check                         verify the T3N SDK path (no key needed)
//   privscan demo                              scripted demo on the fixtures
//
// Default store is local-encrypted (AES-256-GCM). --store t3n needs
// T3N_API_KEY in the environment; without it the command fails with a clear
// message and nothing touches the network.

import { PrivScanAgent } from "./agent.js";
import { LocalEncryptedStore, T3nKvStore } from "./store.js";
import path from "node:path";

const USAGE = `privscan — private secret-leak scanner agent (Terminal 3)

usage:
  privscan scan <path> [--store local|t3n]   scan a file or directory
  privscan list [--store local|t3n]           list stored reports
  privscan show <id> [--store local|t3n]     show a report (redacted)
  privscan ask <id> <question>               ask about a report
  privscan t3n-check                         check the T3N SDK connection path
  privscan demo                              run the scripted demo

stores: local (default, AES-256-GCM at rest) | t3n (Terminal 3 tenant KV, needs T3N_API_KEY)`;

function storeFor(flag) {
  if (flag === "t3n") return new T3nKvStore();
  if (flag && flag !== "local") {
    console.error(`unknown store: ${flag} (use local or t3n)`);
    process.exit(2);
  }
  return new LocalEncryptedStore(path.join(process.cwd(), "data"));
}

function flagValue(args, name) {
  const i = args.indexOf(name);
  return i >= 0 && args[i + 1] ? args[i + 1] : null;
}

function printReport(report) {
  console.log(`target:      ${report.target}`);
  console.log(`scanned:     ${report.scannedAt} (${report.scannedFiles} files)`);
  const s = report.summary;
  console.log(`findings:    ${s.total} (${s.bySeverity.critical} critical, ${s.bySeverity.high} high, ${s.bySeverity.medium} medium) — worst: ${s.worst}`);
  for (const f of report.findings) {
    console.log(`  [${f.severity}] ${f.label} — ${f.file}:${f.line} — ${f.redacted}`);
    console.log(`          ${f.context}`);
  }
}

async function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  const storeFlag = flagValue(process.argv.slice(2), "--store");

  if (!cmd || cmd === "help" || cmd === "--help") {
    console.log(USAGE);
    return;
  }

  if (cmd === "t3n-check") {
    const sdk = await import("@terminal3/t3n-sdk");
    console.log("SDK: @terminal3/t3n-sdk", "(imports OK)");
    sdk.setEnvironment("testnet");
    const t0 = Date.now();
    await sdk.loadWasmComponent();
    console.log(`WASM component loaded in ${Date.now() - t0} ms`);
    const anchor = await sdk.resolveTrustAnchor("testnet");
    console.log(`Trust anchor resolved in ${Date.now() - t0} ms (attestation manifest verified)`);
    console.log("Anchor fields:", Object.keys(anchor).join(", "));
    console.log(
      process.env.T3N_API_KEY
        ? "T3N_API_KEY is set — handshake/authenticate can proceed (run a scan with --store t3n)."
        : "T3N_API_KEY is NOT set — handshake/authenticate is blocked at the key gate. Claim a free test key from the Terminal 3 claim page, then export T3N_API_KEY.",
    );
    return;
  }

  if (cmd === "demo") {
    const { runDemo } = await import("./demo.js");
    await runDemo();
    return;
  }

  const store = storeFor(storeFlag);
  const agent = new PrivScanAgent(store);

  if (cmd === "scan") {
    const target = rest.find((a) => !a.startsWith("--"));
    if (!target) {
      console.error("usage: privscan scan <path> [--store local|t3n]");
      process.exit(2);
    }
    const { id, report } = await agent.scan(target);
    console.log(`report id: ${id}  (store: ${store instanceof T3nKvStore ? "t3n" : "local"})`);
    printReport(report);
    return;
  }

  if (cmd === "list") {
    const items = await store.list();
    if (items.length === 0) {
      console.log("no reports stored yet.");
      return;
    }
    for (const it of items) {
      const s = it.summary;
      console.log(`${it.id}  ${it.target}  ${it.scannedAt}  ${s ? `${s.total} findings, worst ${s.worst}` : it.error || "?"}`);
    }
    return;
  }

  if (cmd === "show") {
    const id = rest[0];
    if (!id) {
      console.error("usage: privscan show <id>");
      process.exit(2);
    }
    printReport(await store.get(id));
    return;
  }

  if (cmd === "ask") {
    const id = rest[0];
    const question = rest.slice(1).join(" ");
    if (!id || !question) {
      console.error('usage: privscan ask <id> "<question>"');
      process.exit(2);
    }
    const report = await store.get(id);
    console.log(agent.ask(report, question));
    return;
  }

  console.error(`unknown command: ${cmd}\n${USAGE}`);
  process.exit(2);
}

main().catch((err) => {
  console.error(`error: ${err.message}`);
  process.exit(1);
});
