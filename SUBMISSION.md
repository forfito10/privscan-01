# DoraHacks submission draft — Terminal 3 Build+Scale Agent Micro Grant

> DO NOT SUBMIT yet — needs the user's DoraHacks account + a claimed T3N key
> (step 1 below) + the demo video. Fill in the bracketed fields at submit time.

## Project name

**PrivScan — a private secret-leak scanner agent on Terminal 3**

## Tagline

Scan a repo for leaked secrets, and store the report where only you can read
it — in a private Terminal 3 tenant KV map. The scan report is as sensitive
as the secrets themselves.

## Description

Every secret scanner uploads your scan report to its own cloud — and that
report contains your live AWS keys, GitHub tokens and Stripe keys. The
scanner becomes the leak.

PrivScan is a deterministic secret-leak scanner agent (12 rules: AWS,
GitHub PATs, Stripe live keys, Slack, npm, Telegram, JWTs, PEM private keys,
generic assignments) with structural redaction: reports store redacted
values only, and a guard refuses any agent answer containing a
credential-shaped value. The agent answers "any critical?", "how many?",
"which files?", "is <aws|github|stripe|…> exposed?" from redacted metadata.

Reports are stored in a private Terminal 3 tenant KV map
(`privscan-reports`), namespaced under the owner's own `did:t3n:...`, so no
other tenant can read or write them. The integration follows the official
T3N quickstart exactly (@terminal3/t3n-sdk 5.44.1): WASM component,
attestation-verified trust anchor, SIWE auth, TenantClient, tenant KV maps.

## Links

- Code repository: [GitHub repo URL — create as forfito10/privscan-01]
- Demo video (≤3 min): [video URL — record from demo/DEMO_SCRIPT.md]
- Live demo / docs: README.md in the repo

## Track / theme

Governance, trust, security & privacy — a security agent that treats its own
output as sensitive data.

## What Terminal 3 is used for

- Tenant identity (`did:t3n:...`) scopes every report to its owner.
- Private tenant KV map (`privscan-reports`) stores scan reports; tenant
  namespace isolation (`z:<tid>:`) keeps other tenants out.
- Trust anchor verification on every connection (attestation manifest).
- (Roadmap) A Rust TEE contract that answers yes/no risk questions inside
  the enclave, so even report metadata never leaves confidential compute.

## Traction plan (the grant is scored 80% traction / 20% visibility)

- Ship the CLI publicly; demo video + post tagging @terminal3io.
- Dogfood it on the author's own repos (security researcher, bug-bounty
  hunter) and share real scan counts.
- The honest current state: 0 external users yet — traction work starts at
  submission. T3 credits consumed during the grant are covered by Terminal 3.

## Submission checklist

- [ ] User claims a free T3N test key (email sign-in on the Terminal 3 claim
      page) and runs `node src/cli.js scan ./fixtures/leaky-app --store t3n`
      to verify live storage end-to-end.
- [ ] Create GitHub repo `forfito10/privscan-01`, push this workspace.
- [ ] Record the demo video (script: demo/DEMO_SCRIPT.md), ≤3 min.
- [ ] Submit on DoraHacks (https://dorahacks.io/hackathon/t3-build-scale-grant/detail)
      with repo link + video before 24 Dec 2026 15:59 UTC (22:59 WIB).
- [ ] Post about it tagging @terminal3io; join the Developer TG group
      @terminal3developer for support/credits.
