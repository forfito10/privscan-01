# PrivScan — a private secret-leak scanner agent on Terminal 3

**One-line pitch:** scan a repo for leaked secrets, and store the report where
only you can read it — in a private Terminal 3 tenant KV map. Scan reports
themselves contain live credentials, so they should never sit in a vendor's
database. PrivScan keeps them in the enclave.

Built for the **Terminal 3 Build+Scale Agent Micro Grant** (DoraHacks,
deadline 24 Dec 2026 15:59 UTC). Top 2 builders share a US$1,800 micro-grant
pool; all T3 credits consumed during the grant are covered by Terminal 3.

## What it does

```
privscan scan ./my-repo            # deterministic scan, redacted report
privscan list                      # list stored reports (metadata only)
privscan show <id>                 # show one report (redacted findings)
privscan ask <id> "any critical?"  # agent answers from redacted metadata
privscan t3n-check                 # verify the T3N SDK connection path
privscan demo                      # scripted demo on the fixtures
```

- **Scanner** (`src/scanner.js`): 12 deterministic rules — AWS keys, GitHub
  PATs (classic + fine-grained + OAuth), Stripe live keys, Slack, npm,
  Telegram bot tokens, JWTs, PEM private keys, plus generic
  `password/api_key/token/secret = value` assignments. Placeholders
  (`change-me`, `your-api-key-here`, `xxx…`) never trigger. No LLM, no
  high-entropy guessing — every finding is a known token shape.
- **Redaction is structural, not cosmetic**: reports store redacted values
  only (first 4 + last 2 chars). Tests prove no raw fixture value appears in
  any report, stored file, or agent answer.
- **Agent Q&A** (`src/agent.js`): answers "any critical?", "how many?",
  "which files?", "worst?", "is <aws|github|stripe|slack|jwt|private key>
  exposed?" from redacted metadata. Anything else gets an explicit
  "can't answer" + the list of questions it can answer. A credential-shape
  guard refuses any answer containing a credential-shaped value.
- **Private storage** (`src/store.js`): two backends, one interface.
  - `local` (default): AES-256-GCM at rest, key file 0600. Dev/demo fallback.
  - `t3n`: reports live in a private tenant KV map (`privscan-reports`),
    namespaced under your own `did:t3n:...` — no other tenant can read or
    write them. Needs `T3N_API_KEY` (free test key, self-serve from the
    Terminal 3 claim page).

## Quickstart

```bash
npm install
npm test            # 11 tests, all offline
node src/cli.js demo
node src/cli.js scan ./some-repo
```

To use the Terminal 3 backend:

```bash
# 1. Claim a free test key (sign in with an email on the Terminal 3 claim
#    page — docs.terminal3.io > Claim Your API Key & credits). Key is shown once.
export T3N_API_KEY=<your key>
node src/cli.js t3n-check     # verifies SDK + trust anchor, then the key gate
node src/cli.js scan ./some-repo --store t3n
```

## How the Terminal 3 integration works

`src/store.js` (`T3nKvStore`) follows the official quickstart exactly
(@terminal3/t3n-sdk 5.44.1, verified against the installed type declarations):

1. `setEnvironment("testnet")`, `loadWasmComponent()`
2. `resolveTrustAnchor("testnet")` — fetches + signature-verifies the
   attestation manifest (no key needed; verified live: resolves in ~1.2 s)
3. `T3nClient` with `EthSign: metamask_sign(address, undefined, apiKey)`
4. `handshake()` → `authenticate(createEthAuthInput(address))` → `did:t3n:...`
5. `TenantClient({ t3n, baseUrl: getNodeUrl(), tenantDid })` → `tenant.me()`
6. `maps.create({ tail: "privscan-reports", visibility: "Private", writers, readers })`
7. `maps.entrySet(tail, reportId, json)` / `entryGet(tail, reportId)`

## Honest limitations

- **Live T3N storage is NOT yet tested end-to-end**: claiming a key needs an
  email sign-in (an account step), which is out of scope for this build. The
  code path is complete and import-verified; `t3n-check` verifies everything
  up to the key gate (WASM + trust anchor live). First run with a real key is
  step 1 in STATUS.md.
- **Map ACL tightening is TODO**: readers/writers are set to `"all"` so the
  owner's management-surface reads work; the SDK types scope those sets to
  *contract* access. Scoping them to a future PrivScan TEE contract id via
  `maps.update()` is a one-line change once that contract exists.
- **T3N `list()` uses an index entry** (`__index`) because the tenant KV
  surface has no list/iterate call for map entries.
- **No Rust TEE contract yet**: the privacy story is currently "private KV
  map + redaction", not "logic runs inside the enclave". A TEE contract that
  answers yes/no questions inside the enclave (so even the report metadata
  never leaves) is the natural next step.

## Layout

```
src/scanner.js   detection rules + redaction
src/store.js     LocalEncryptedStore + T3nKvStore
src/agent.js     scan pipeline + rule-based Q&A + leak guard
src/cli.js       CLI
src/demo.js      scripted demo
scripts/t3n-check.mjs   standalone T3N connectivity check
fixtures/        fake-secret samples (leaky / clean / placeholders)
tests/           11 tests (node:test, offline)
```

## License

MIT. Fixture secrets are all fake (`AKIAIOSFODNN7EXAMPLE` is AWS's own
documented example key; all other values are invented for testing).
