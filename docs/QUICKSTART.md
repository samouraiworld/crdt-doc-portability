# Quickstart & Plugin Developer Integration Guide

This guide shows how to export, verify, and bridge **Yjs + BlockNote** collaborative documents (such as **La Suite Docs** documents or custom workspace plugins) into deterministic `.wcdoc` archives and **NextGraph** local-first CRDT + RDF bundles in under 5 minutes.

---

## 1. Architecture at a Glance

```text
BlockNote 0.22 / Yjs CRDT binary (.yjs, V1 or V2)
        │
        │  1. Pre-allocation Yjs V1/V2 multi-client struct budget check (anti-OOM)
        │  2. Headless ProseMirror/BlockNote schema projection + raw-XML unknown-block preservation
        │  3. Strict CommonMark/GFM emitter (0 raw HTML AST nodes, bidi stripping, URL lattice)
        │  4. Explicit loss taxonomy (loss-report.json) & HMAC-pseudonymized comments
        ▼
  ┌─────────────────────────────────────────┐       ┌──────────────────────────────────────────┐
  │  .wcdoc Interchange Archive (v0.1)      │       │  NextGraph Bridge (wc.nextgraph.bridge)  │
  │  • manifest.json (SHA-256 of all files) │       │  • Lossless Yjs CRDT state (base64+SHA)  │
  │  • document.md   (safe GFM projection)  │       │  • W3C RDF 1.1 N-Triples (graph.nt)      │
  │  • anchors.json  (stable block anchors) │       │  • Live SDK adapter: YXml + SPARQL 1.1   │
  │  • comments.json (HMAC pseudonymized)   │       │    INSERT DATA (preflight-verified)      │
  │  • loss-report.json (zero silent loss)  │       └──────────────────────────────────────────┘
  └─────────────────────────────────────────┘
```

---

## 2. Run Locally in 60 Seconds (100% Offline)

```bash
git clone https://github.com/samouraiworld/crdt-doc-portability.git
cd crdt-doc-portability
npm ci
make verify   # 25/25 Vitest (corpus + security + fast-check properties), tsc --noEmit, 12/12 mutants, Z3 SMT

# Export a real BlockNote/Yjs fixture to a deterministic .wcdoc bundle and verify its SHA-256 manifest
npx tsx packages/converter/src/cli.ts export \
  --in corpus/v1/01-basic-structured/input.yjs \
  --out /tmp/doc.wcdoc
npx tsx packages/converter/src/cli.ts verify --bundle /tmp/doc.wcdoc

# Round-trip through the NextGraph CRDT + W3C RDF 1.1 bridge
npx tsx packages/converter/src/cli.ts export-nextgraph \
  --in corpus/v1/01-basic-structured/input.yjs \
  --out /tmp/doc.ngdoc
npx tsx packages/converter/src/cli.ts import-nextgraph \
  --in /tmp/doc.ngdoc \
  --out /tmp/rebuilt.wcdoc

# Run the NextGraph SDK session adapter demo (offline harness or NG_LIVE_SDK=1)
npm run demo:nextgraph
```

---

## 3. Embed in a La Suite Docs / BlockNote Plugin (TypeScript API)

### A. Convert a Yjs update to `.wcdoc` with explicit loss reporting

```ts
import { readFileSync } from "node:fs";
import {
  convertYjsToInterchange,
  verifyInterchangeBundle,
  writeInterchangeBundle,
} from "./packages/converter/src/index.js";

const yjsBytes = new Uint8Array(readFileSync("document.yjs"));

const result = convertYjsToInterchange(yjsBytes, {
  documentId: "doc-meeting-notes",
  title: "Q4 Architecture Review",
  // Strict YYYY-MM-DDTHH:MM:SSZ (or null for deterministic reproducible builds)
  exportedAtUtc: "2026-12-14T12:00:00Z",
  // Optional: when exporting comments, a secret salt (>= 16 chars) is mandatory (GDPR Art. 4(5))
  // comments: threads,
  // pseudonymSalt: process.env.WCDOC_PSEUDONYM_SALT!,
});

// Inspect every degraded or dropped construct — nothing is silently lost
console.log("Summary:", result.lossReport.summary);
console.log("Events:", result.lossReport.events);

// Atomic write + tamper/symlink-safe verification (O_NOFOLLOW | O_NONBLOCK)
writeInterchangeBundle("/tmp/meeting-notes.wcdoc", result);
const verifiedManifest = verifyInterchangeBundle("/tmp/meeting-notes.wcdoc");
console.log("Verified SHA-256:", verifiedManifest.source_state_sha256);
```

### B. Export & mount into a NextGraph session (`YXml` + `SPARQL INSERT DATA`)

```ts
import {
  exportYjsToNextGraphBridge,
  importNextGraphBridgeToInterchange,
  mountBridgeToNextGraphSession,
} from "./packages/converter/src/index.js";

// 1. Produce a self-verifying CRDT + W3C RDF 1.1 N-Triples envelope (Yjs v1 for NextGraph YXml)
const bridge = exportYjsToNextGraphBridge(yjsBytes, {
  documentId: "doc-meeting-notes",
  title: "Q4 Architecture Review",
});

// 2. Verify full CRDT -> manifest -> canonical RDF derivation offline before importing
const rebuilt = importNextGraphBridgeToInterchange(bridge);
console.log(
  "Lossless parity:",
  rebuilt.conversion.manifest.source_state_sha256 === bridge.envelope.crdt.state_sha256,
);

// 3. Mount into a live NextGraph SDK session (`doc_create` -> `discrete_update` -> `update_header` -> `sparql_update`)
// Preflight verifies canonical RDF derivation, Yjs v1 encoding, NURI syntax, and SPARQL 1.1 §19.2 escapes
// BEFORE performing any SDK mutation.
const mounted = await mountBridgeToNextGraphSession(nextgraphSdk, sessionId, bridge, {
  crdt: "YXml",
  destination: "store",
});
console.log("Mounted NextGraph NURI:", mounted.docNuri);
```

---

## 4. Built-in Security & Fidelity Guarantees

| Guarantee | Mechanism |
|---|---|
| **Zero raw HTML injection** | Inline code spans normalize `\r`/`\n` and coalesce adjacent code runs; rejected links never merge backticks; `remark-parse` + `remark-gfm` property tests assert 0 `html` AST nodes. |
| **No GFM structure hijacking** | Paragraph lines escape headings, lists, and GFM table delimiter rows (`---|---`, `:---:`). |
| **Anti-OOM Yjs decoding** | Both **Yjs V1** and **Yjs V2** updates pass a streaming multi-client struct precheck (`BoundedUpdateDecoderV1/V2` via `Y.parseUpdateMetaV2`) before `Y.applyUpdate*` allocates arrays. |
| **Safe local bundle I/O** | `verifyInterchangeBundle()` enforces `lstatSync` + `O_NOFOLLOW \| O_NONBLOCK` + byte caps and rejects undeclared files in the archive. |
| **SPARQL & RDF 1.1 safety** | Strict N-Triples grammar, bidi/zero-width/control escaping, lone UTF-16 surrogate rejection, and SPARQL 1.1 §19.2 `\uXXXX` escape checks before `sparql_update`. |

---

## 5. Next Reading

- Interchange specification: [`spec/v0.1.md`](../spec/v0.1.md)
- Reference corpus (5 real BlockNote 0.22 / Yjs fixtures): [`corpus/v1/`](../corpus/v1/)
- NextGraph SDK live demo: [`examples/nextgraph_live_demo.ts`](../examples/nextgraph_live_demo.ts)
- Formal Z3 SMT proofs: [`formal/verify_portability.py`](../formal/verify_portability.py)
