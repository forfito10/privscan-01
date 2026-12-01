// PrivScan report stores.
//
// A report CONTAINS live secrets (redacted in the report body, but the
// finding metadata still says exactly where a live key lives). It must never
// sit in plaintext on shared infrastructure. Two backends implement the same
// interface — `save(report) / get(id) / list() / remove(id)`:
//
//  - LocalEncryptedStore (default for local dev/demo): AES-256-GCM at rest.
//    Honest label: this is a LOCAL fallback, not the T3N integration.
//  - T3nKvStore: the real Terminal 3 integration. Reports live in a private
//    tenant KV map (`privscan-reports`), namespaced under the caller's own
//    tenant DID (`z:<tid>:`), so no other tenant can read or write them.
//    Requires T3N_API_KEY in the environment (claimed self-serve from the
//    Terminal 3 claim page). No key -> constructor throws a clear error and
//    nothing touches the network.
//
// T3N SDK surface used (verified against @terminal3/t3n-sdk 5.44.1 type
// declarations + docs.terminal3.io quickstart / set-up-dev-env / reference):
//   setEnvironment, loadWasmComponent, resolveTrustAnchor, eth_get_address,
//   metamask_sign, createEthAuthInput, T3nClient, TenantClient, getNodeUrl
//   tenant.maps.create({ tail, visibility, writers, readers })
//   tenant.maps.entrySet(tail, key, value) / entryGet(tail, key)
//   tenant.maps.getStatus(tail) / tenant.maps.delete(tail)
//
// ACL note (TO-VERIFY live once a key exists): the SDK reference says
// readers/writers "default to deny — set explicitly", and the type
// declarations scope those sets to *contract* access (`"all" |
// { only: <contractId[]> }`). Tenant-namespace isolation (`z:<tid>:`) is what
// keeps other tenants out. This code sets readers/writers to "all" so the
// owner's own management-surface reads (entryGet) work; the planned
// tightening is to scope readers/writers to the PrivScan TEE contract id via
// maps.update() once that contract is registered. See STATUS.md.

import { randomBytes, createCipheriv, createDecipheriv, createHash } from "node:crypto";
import { promises as fs } from "node:fs";
import path from "node:path";

export const T3N_MAP_TAIL = "privscan-reports";

function reportId(report) {
  const h = createHash("sha256")
    .update(JSON.stringify([report.target, report.scannedAt, report.summary.total]))
    .digest("hex");
  return `rep_${report.scannedAt.replace(/[-:.TZ]/g, "")}_${h.slice(0, 12)}`;
}

// ---------------------------------------------------------------------------
// Local encrypted store (dev/demo fallback)
// ---------------------------------------------------------------------------
export class LocalEncryptedStore {
  constructor(dir) {
    this.dir = dir || path.join(process.cwd(), "data");
    this.keyFile = path.join(this.dir, ".key");
    this.reportsDir = path.join(this.dir, "reports");
    this._key = null;
  }

  async _loadKey() {
    if (this._key) return this._key;
    await fs.mkdir(this.dir, { recursive: true });
    try {
      const hex = (await fs.readFile(this.keyFile, "utf8")).trim();
      if (!/^[0-9a-f]{64}$/.test(hex)) throw new Error("bad key file");
      this._key = Buffer.from(hex, "hex");
    } catch {
      // No key yet (or unreadable): generate one, store 0600. Env override wins.
      if (process.env.PRIVSCAN_LOCAL_KEY && /^[0-9a-f]{64}$/.test(process.env.PRIVSCAN_LOCAL_KEY)) {
        this._key = Buffer.from(process.env.PRIVSCAN_LOCAL_KEY, "hex");
      } else {
        this._key = randomBytes(32);
        await fs.writeFile(this.keyFile, this._key.toString("hex"), { mode: 0o600 });
      }
    }
    return this._key;
  }

  async save(report) {
    const key = await this._loadKey();
    const id = reportId(report);
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", key, iv);
    const plaintext = JSON.stringify({ ...report, id });
    const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
    const tag = cipher.getAuthTag();
    await fs.mkdir(this.reportsDir, { recursive: true });
    await fs.writeFile(
      path.join(this.reportsDir, `${id}.json`),
      JSON.stringify({ iv: iv.toString("hex"), tag: tag.toString("hex"), data: ciphertext.toString("hex") }),
      { mode: 0o600 },
    );
    return id;
  }

  async get(id) {
    const key = await this._loadKey();
    const raw = JSON.parse(await fs.readFile(path.join(this.reportsDir, `${id}.json`), "utf8"));
    const decipher = createDecipheriv("aes-256-gcm", key, Buffer.from(raw.iv, "hex"));
    decipher.setAuthTag(Buffer.from(raw.tag, "hex"));
    const plaintext = Buffer.concat([
      decipher.update(Buffer.from(raw.data, "hex")),
      decipher.final(),
    ]).toString("utf8");
    return JSON.parse(plaintext);
  }

  async list() {
    await fs.mkdir(this.reportsDir, { recursive: true });
    const files = (await fs.readdir(this.reportsDir)).filter((f) => f.endsWith(".json"));
    const out = [];
    for (const f of files.sort()) {
      try {
        const r = await this.get(f.replace(/\.json$/, ""));
        out.push({ id: r.id, target: r.target, scannedAt: r.scannedAt, summary: r.summary });
      } catch {
        // corrupted / undecryptable entry: report it, don't crash the list
        out.push({ id: f.replace(/\.json$/, ""), target: "?", scannedAt: "?", summary: null, error: "undecryptable" });
      }
    }
    return out;
  }

  async remove(id) {
    await fs.unlink(path.join(this.reportsDir, `${id}.json`));
  }
}

// ---------------------------------------------------------------------------
// Terminal 3 tenant-KV store (the real integration)
// ---------------------------------------------------------------------------
export class T3nKvStore {
  constructor(apiKey) {
    this.apiKey = apiKey || process.env.T3N_API_KEY || "";
    if (!this.apiKey) {
      throw new Error(
        "T3N_API_KEY is not set. Claim a free test key at the Terminal 3 claim page " +
          "(docs.terminal3.io > Claim Your API Key & credits), then export T3N_API_KEY=<key>. " +
          "No account of ours exists yet, so the T3N backend cannot be used until then.",
      );
    }
    this._tenant = null;
    this._did = null;
    this._mapReady = false;
  }

  get tenantDid() {
    return this._did;
  }

  async connect() {
    if (this._tenant) return this._tenant;
    const sdk = await import("@terminal3/t3n-sdk");
    sdk.setEnvironment("testnet");
    const wasmComponent = await sdk.loadWasmComponent();
    const address = sdk.eth_get_address(this.apiKey);
    const t3n = new sdk.T3nClient({
      trustAnchor: await sdk.resolveTrustAnchor("testnet"),
      wasmComponent,
      handlers: { EthSign: sdk.metamask_sign(address, undefined, this.apiKey) },
    });
    await t3n.handshake();
    const did = await t3n.authenticate(sdk.createEthAuthInput(address));
    this._did = did.value; // did:t3n:... — never constructed by hand
    this._tenant = new sdk.TenantClient({ t3n, baseUrl: sdk.getNodeUrl(), tenantDid: this._did });
    await this._tenant.tenant.me(); // throws if the session is bad
    return this._tenant;
  }

  async _ensureMap() {
    if (this._mapReady) return;
    const tenant = await this.connect();
    const status = await tenant.maps.getStatus(T3N_MAP_TAIL);
    if (status === "absent") {
      await tenant.maps.create({
        tail: T3N_MAP_TAIL,
        visibility: "Private",
        writers: "all",
        readers: "all",
      });
    }
    this._mapReady = true;
  }

  async save(report) {
    await this._ensureMap();
    const id = reportId(report);
    await this._tenant.maps.entrySet(T3N_MAP_TAIL, id, JSON.stringify({ ...report, id }));
    return id;
  }

  async get(id) {
    await this._ensureMap();
    const raw = await this._tenant.maps.entryGet(T3N_MAP_TAIL, id);
    if (raw === null) throw new Error(`report ${id} not found in T3N map ${T3N_MAP_TAIL}`);
    return JSON.parse(raw);
  }

  async list() {
    // The tenant KV surface has no list/iterate call for map entries, so the
    // index is itself a map entry ("__index"), updated on every save.
    // Honest limitation, documented in STATUS.md.
    await this._ensureMap();
    const raw = await this._tenant.maps.entryGet(T3N_MAP_TAIL, "__index");
    if (!raw) return [];
    return JSON.parse(raw);
  }

  async _updateIndex(entry) {
    const index = await this.list();
    const next = [entry, ...index.filter((e) => e.id !== entry.id)];
    await this._tenant.maps.entrySet(T3N_MAP_TAIL, "__index", JSON.stringify(next));
  }

  async remove(id) {
    await this._ensureMap();
    await this._tenant.maps.entrySet(T3N_MAP_TAIL, id, JSON.stringify({ deleted: true, id }));
    const index = await this.list();
    await this._tenant.maps.entrySet(
      T3N_MAP_TAIL,
      "__index",
      JSON.stringify(index.filter((e) => e.id !== id)),
    );
  }
}

// Save through either backend and keep the T3N index in sync when applicable.
export async function saveReport(store, report) {
  const id = await store.save(report);
  if (store instanceof T3nKvStore) {
    await store._updateIndex({ id, target: report.target, scannedAt: report.scannedAt, summary: report.summary });
  }
  return id;
}
