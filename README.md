# CRDT Document Portability

Open test corpus and zero-server client-side document reversibility converter for Yjs and BlockNote collaborative editors, with deterministic fidelity and loss reporting.

Initial contribution by **Samouraï Coop**, designed for open digital workspace ecosystems converging on Yjs/Yrs and BlockNote/ProseMirror (such as La Suite Docs, ELFA, CryptPad, and Workspace Commons).

## Problem Statement

Multiple European open-source workspace platforms store collaborative documents as Yjs/Yrs CRDTs using rich block schemas (BlockNote, ProseMirror, Tiptap). While the underlying CRDT transport is shared, document schemas diverge on tables, nested lists, anchored comments, custom callouts, and attachments. Users seeking true data reversibility cannot tell what survives an export and what is silently dropped.

## What This Repository Provides

- **[Specification (`spec/v0.1.md`)](./spec/v0.1.md)** (`CC-BY-4.0`): open interchange archive format (`wc.doc.interchange.v0.1`), deterministic BlockNote/Yjs schema mapping rules, explicit loss taxonomy, and zero-server confidentiality guarantees.
- **[Implementation Plan (`PLAN.md`)](./PLAN.md)**: milestone plan for the 5-document public reference corpus (`corpus/v1/`), pure client-side TypeScript converter, loss-report generator, and conformance CLI.

## Quickstart

```bash
make help
make verify
```

## Licensing & Governance

- Code, fixtures, and test harnesses: [MIT License](./LICENSE).
- Specification documents under `spec/`: [CC-BY-4.0](./LICENSE-SPEC).
- Contributions follow the [Developer Certificate of Origin](./CONTRIBUTING.md).
- Security disclosures follow [SECURITY.md](./SECURITY.md).
