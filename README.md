# CRDT Document Portability

Open test corpus and zero-server client-side document reversibility converter for Yjs and BlockNote collaborative editors, with deterministic fidelity and loss reporting.

Initial contribution by **Samouraï Coop**, designed for open digital workspace ecosystems converging on Yjs/Yrs and BlockNote/ProseMirror (such as La Suite Docs, ELFA, CryptPad, and Workspace Commons).

## Problem Statement

Multiple European open-source workspace platforms store collaborative documents as Yjs/Yrs CRDTs using rich block schemas (BlockNote, ProseMirror, Tiptap). While the underlying CRDT transport is shared, document schemas diverge on tables, nested lists, anchored comments, custom callouts, and attachments. Users seeking true data reversibility cannot tell what survives an export and what is silently dropped.

## What This Repository Provides

- **[Quickstart & Plugin Developer Guide (`docs/QUICKSTART.md`)](./docs/QUICKSTART.md)**: 5-minute offline CLI walkthrough, TypeScript API for BlockNote / La Suite Docs plugins, NextGraph SDK session mounting, and security invariants.
- **[Specification (`spec/v0.1.md`)](./spec/v0.1.md)** (`CC-BY-4.0`): open interchange archive format (`wc.doc.interchange.v0.1`), deterministic BlockNote/Yjs schema mapping rules, explicit loss taxonomy, and zero-server confidentiality guarantees.
- **[Reference Corpus (`corpus/v1/`)](./corpus/v1/)**: 5 real BlockNote `0.22.0` / Yjs binary documents with SHA-256 checksummed expected `.wcdoc` bundles.
- **Client-Side Converter & CLI (`packages/converter/`)**: deterministic `.wcdoc` exporter/verifier plus a reversible **NextGraph-compatible local-first CRDT + RDF N-Triples bridge** (`wc.nextgraph.bridge.v0.1`, schema in [`schemas/nextgraph-envelope.schema.json`](./schemas/nextgraph-envelope.schema.json)) preserving lossless Yjs CRDT state alongside W3C RDF 1.1 N-Triples (`graph.nt`). Comment authors are HMAC-pseudonymized by default; document contents remain cleartext inside local bundles and rely on the host local-first store (e.g., NextGraph E2EE storage) for encryption at rest.
- **[Implementation Plan (`PLAN.md`)](./PLAN.md)**: milestone plan and architectural notes.
- **Formal & Deterministic Verification**:
  - **[Z3 SMT specification proofs (`formal/verify_portability.py`)](./formal/verify_portability.py)**: non-vacuous UNSAT proofs over the abstract specification models (exact Base64 envelope budget arithmetic `16 MiB` Yjs / `64 MiB` attachments / `96 MiB` envelope, `validateLinkUrl()` decision lattice, UTF-16 surrogate-pair/bidi N-Triples step model, and bridge integrity/symlink gates).
  - **Deterministic property-based tests (`tests/properties.test.ts`)**: fixed-seed (`fast-check`, `seed: 20261213`) executable tests against the TypeScript implementation verifying byte-identical CRDT + NextGraph round-trip parity, entity-obfuscated URL neutralization, RDF bidi escaping, and lone-surrogate rejection.
  - **Security mutation gate (`scripts/mutation-check.mjs`)**: isolated baseline + 100% kill-rate verification over 12 critical security guards (requiring structured Vitest assertion failures and rejecting suite/import/syntax errors).

## Quickstart

```bash
make help
make verify

# Export a Yjs document to a .wcdoc bundle and verify it
npx tsx packages/converter/src/cli.ts export --in corpus/v1/01-basic-structured/input.yjs --out /tmp/doc.wcdoc
npx tsx packages/converter/src/cli.ts verify --bundle /tmp/doc.wcdoc

# Round-trip through a local-first NextGraph CRDT + RDF N-Triples envelope
npx tsx packages/converter/src/cli.ts export-nextgraph --in corpus/v1/01-basic-structured/input.yjs --out /tmp/doc.ngdoc
npx tsx packages/converter/src/cli.ts import-nextgraph --in /tmp/doc.ngdoc --out /tmp/rebuilt.wcdoc

# Run the NextGraph SDK session adapter demo (offline protocol harness, or NG_LIVE_SDK=1 with `nextgraph` installed)
npm run demo:nextgraph
```

## Licensing & Governance

- Code, fixtures, and test harnesses: [MIT License](./LICENSE).
- Specification documents under `spec/`: [CC-BY-4.0](./LICENSE-SPEC).
- Contributions follow the [Developer Certificate of Origin](./CONTRIBUTING.md).
- Security disclosures follow [SECURITY.md](./SECURITY.md).
