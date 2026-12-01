import { setEnvironment, loadWasmComponent, resolveTrustAnchor } from "@terminal3/t3n-sdk";
setEnvironment("testnet");
const t0 = Date.now();
const wasm = await loadWasmComponent();
console.log("WASM component loaded in", Date.now() - t0, "ms");
const anchor = await resolveTrustAnchor("testnet");
console.log("Trust anchor resolved in", Date.now() - t0, "ms total");
console.log("Anchor keys:", Object.keys(anchor).join(", "));
console.log("T3N testnet node reachable + attestation manifest verified (no API key needed for this step)");
