# Demo video script — PrivScan (≤ 3 minutes)

Record with: `node src/cli.js demo` + `node src/cli.js t3n-check` in a terminal.
All fixture secrets are FAKE. Total runtime of the demo: ~5 seconds.

## 0:00–0:20 — The problem
"Every secret scanner uploads your scan report to its own cloud. That report
contains your live AWS keys, your GitHub tokens, your Stripe keys. The scanner
becomes the leak. PrivScan scans locally and stores the report where only you
can read it — in a private Terminal 3 tenant KV map."

## 0:20–1:00 — Scan (terminal)
Run: `node src/cli.js demo`
- Show the scan of `fixtures/leaky-app`: 7 findings — 4 critical, 2 high,
  1 medium. Point at the lines: AWS key, GitHub PAT, Stripe live key,
  PEM private key, Slack token, Telegram token, DB password.
- Point out: every value is redacted (`AKIA••••••••••••••LE`) — the raw
  secret never appears in the report, the terminal, or the stored file.

## 1:00–1:40 — Ask the agent (terminal)
- `any critical?` → "YES — 4 critical findings… Rotate those credentials."
- `is stripe exposed?` → "YES — 1 stripe credential exposed."
- `worst?` → "Risk: CRITICAL. 7 findings…"
- Say: "Answers come from redacted metadata only. The agent literally cannot
  show you a secret — there is a guard that refuses any answer containing a
  credential-shaped value."

## 1:40–2:20 — The Terminal 3 part (terminal)
Run: `node src/cli.js t3n-check`
- WASM component loads, trust anchor resolves from testnet (attestation
  manifest verified — show the fields: expected_peer_ids, rtmr1_allowlist…).
- "With a free test key, the same report goes to a private KV map namespaced
  under your own did:t3n — no other tenant can read it. All T3 credits during
  the grant are covered by Terminal 3."

## 2:20–3:00 — Who it's for + close
- "For any team that scans code for secrets: your findings are as sensitive
  as the secrets themselves. PrivScan is open source, deterministic — no LLM
  guessing — and the T3N backend is one env var away."
- Show repo URL + `npm test` passing (11 tests) as the last frame.
