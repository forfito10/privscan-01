# STATUS — Terminal 3 Build+Scale Agent Micro Grant: PrivScan

Built 1 Dec 2026 ~20:00 WIB. NOT submitted — needs the user's DoraHacks
account + a claimed T3N key + a demo video (see SUBMISSION.md checklist).

## The grant (verified from the official DoraHacks page, read 1 Dec 2026)

- **Name:** Terminal 3 Build+Scale Agent Micro Grant (DoraHacks)
  https://dorahacks.io/hackathon/t3-build-scale-grant/detail
- **Prize:** top 2 builders share a **US$1,800 cash micro-grant pool**.
  Plus: all T3 credits consumed during the grant covered by Terminal 3;
  post-grant top teams referred to Google Cloud for $100k+ GCP credits;
  winning builds listed in Terminal 3's curated Agent Directory.
- **Deadline:** 24 Dec 2026 15:59 UTC = **22:59 WIB**. Submissions opened
  10 Nov 2026. Requires a code repository link + a demo video.
- **What they want:** trusted AI agents that solve a real problem, focused
  on governance / trust / security / privacy, built on the Terminal 3
  Developer Platform — "No more prototypes, let's start getting real users."
- **Scoring (this is the decisive part):**
  - **Traction 80%** — user adoption during the grant period, gauged by
    credits consumed across unique DIDs + submitted user dashboard/analytics
    or other proof.
  - **Visibility 20%** — hype/visibility online (follow their X, join the
    Developer TG group @terminal3developer, social impressions, tag
    @terminal3io).
- **Explicitly NOT for:** "Bounty hunters and anyone who just spams projects
  by using AI to build hopefully to get some prizes." AI-built code is fine,
  but only with real execution for user adoption. Existing builds may be
  submitted if well-integrated with the T3 SDK.

## Honest competitiveness assessment

**Credible shot: LOW as a pure code submission, REAL only with traction work.**

- The grant is a traction contest, not a code contest: 80% of the score is
  real users consuming T3 credits under unique DIDs during the grant period.
  A submission with zero users scores near-zero on 80% of the criteria,
  however good the code is.
- What we have is genuinely good for the theme (security + privacy is
  exactly their focus, the privacy story is real and the code is tested),
  but today it has **0 external users and 0 T3 credits consumed**.
- The realistic path to a top-2 finish: submit early, then actually get
  people to use it — the author dogfooding it on his own repos, a post
  tagging @terminal3io, and ideally a few real developers running scans
  with the T3N backend. That is marketing work, not more code, and it needs
  the user's X/TG presence.
- Do NOT expect a payout from the code alone. This is a lottery ticket with
  a real product behind it, not a sure thing.

## What was built: PrivScan

A private secret-leak scanner agent. Scan a repo for leaked secrets; store
the report where only you can read it — a private Terminal 3 tenant KV map.
Scan reports contain live credentials, so they should never sit in a
vendor's database.

- `src/scanner.js` — 12 deterministic rules (AWS, GitHub PAT classic /
  fine-grained / OAuth, Stripe live, Slack, npm, Telegram, JWT, PEM private
  key, generic assignments). Placeholders never trigger. No LLM, no entropy
  guessing. Redaction is structural: reports store redacted values only.
- `src/store.js` — two backends, one interface. `LocalEncryptedStore`
  (AES-256-GCM, dev/demo fallback) and `T3nKvStore` (real T3N integration:
  private map `privscan-reports`, namespaced under the owner's `did:t3n:`).
- `src/agent.js` — scan pipeline + rule-based Q&A ("any critical?", "how
  many?", "which files?", "worst?", "is <type> exposed?") from redacted
  metadata, plus a credential-shape guard that refuses leaking answers.
- `src/cli.js` — `scan / list / show / ask / t3n-check / demo`.
- `src/demo.js`, `demo/DEMO_SCRIPT.md` — scripted demo + ≤3-min video script.
- `fixtures/` — fake-secret samples (leaky / clean / placeholders).
- `tests/privscan.test.js` — 11 tests, `node --test`, all offline.

## Test evidence (run 1 Dec 2026, Node v24.22.1, @terminal3/t3n-sdk 5.44.1)

- `npm test` — **11/11 pass** (redaction, all 12 rules incl. true
  positives/negatives, placeholder filtering, summarize, local-store
  round-trip + ciphertext-leak check, T3N key-gate error, agent end-to-end
  on fixtures, Q&A + no-leak guard). Duration ~0.2 s.
- `node src/cli.js demo` — leaky fixture: **7 findings (4 critical, 2 high,
  1 medium)** across 3 files; clean fixture: 0; placeholders: 0. All findings
  redacted; Q&A answers correct; no raw fixture value appears in any report,
  stored file, or answer (asserted by tests).
- `node src/cli.js t3n-check` — **live, no key needed**: SDK imports OK,
  WASM component loads in ~100 ms, trust anchor resolves from testnet in
  ~1.2 s with attestation fields (`expected_peer_ids`, `rtmr3_allowlist`,
  `rtmr1_allowlist`, `sev_snp_measurement_allowlist`). Key gate correctly
  reported: `T3N_API_KEY is NOT set`.
- Two bugs found and fixed during testing: Telegram token pattern required
  exactly 35 chars after the colon (real tokens are 35+); the generic
  assignment rule's leading `\b` missed UPPER_SNAKE keys
  (`DATABASE_PASSWORD`) because `_` is a word character.

## What is NOT verified (honest gaps)

1. **Live T3N storage end-to-end is untested.** Claiming a key requires
   signing in with an email on the Terminal 3 claim page — an account step
   this build deliberately did not do. The code path is complete and follows
   the official quickstart + installed SDK type declarations exactly
   (`T3nClient` → handshake → authenticate → `TenantClient` →
   `maps.create/entrySet/entryGet`), and everything up to the key gate is
   verified live. First run with a real key is checklist item 1 in
   SUBMISSION.md.
2. **Map ACL tightening is TODO.** `maps.create` sets readers/writers to
   `"all"` so the owner's management-surface reads work; the SDK types scope
   those sets to *contract* access. Scoping them to a future PrivScan TEE
   contract id via `maps.update()` is a one-line change once that contract
   exists. Tenant-namespace isolation (`z:<tid>:`) is what keeps other
   tenants out today.
3. **T3N `list()` uses an index entry** (`__index`) because the tenant KV
   surface has no list/iterate call for map entries.
4. **No Rust TEE contract yet.** The privacy story today is "private KV map
   + redaction", not "logic runs inside the enclave". A TEE contract that
   answers yes/no risk questions inside the enclave is the natural next step
   (and the strongest differentiator for the grant's "trust" theme).
5. **No users, no traction, no repo, no video yet.** See SUBMISSION.md.

## Costs / safety

- **$0 spent.** npm packages are free; no wallet, no funding, no paid API.
- No accounts created, nothing submitted, no seed phrase / private key
  touched. The only key material in the workspace is the auto-generated
  local-store AES key in `data/.key` (0600, generated by the tool itself for
  the dev fallback) — it encrypts fake fixture reports only.
- Fixture secrets are all fake (`AKIAIOSFODNN7EXAMPLE` is AWS's documented
  example key).

## Files

- `~/workspace/terminal3-grant/` — project root
  - `README.md`, `SUBMISSION.md`, `STATUS.md` (this file)
  - `package.json` (deps: `@terminal3/t3n-sdk` 5.44.1 only)
  - `src/` scanner, store, agent, cli, demo
  - `scripts/t3n-check.mjs`, `tests/privscan.test.js`
  - `fixtures/`, `demo/DEMO_SCRIPT.md`
  - `data/` — generated local-store state (gitignored)
