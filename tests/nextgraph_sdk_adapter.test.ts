/** Tests for NextGraph SDK live adapter (doc_create, discrete_update, sparql_update, doc_subscribe). */

import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";

import { describe, expect, it } from "vitest";

import {
  InMemoryNextGraphSdk,
  buildSparqlInsertFromBridge,
  convertYjsToInterchange,
  exportNextGraphDocToInterchange,
  exportYjsToNextGraphBridge,
  mountBridgeToNextGraphSession,
  validateNextGraphNuri,
} from "../packages/converter/src/index.js";

const REPO_ROOT = resolve(import.meta.dirname, "..");
const CORPUS_SCENARIOS = [
  "01-basic-structured",
  "02-tables-and-layout",
  "03-attachments-and-media",
  "04-comments-and-annotations",
  "05-unknown-and-adversarial",
] as const;

describe("NextGraph SDK live adapter", () => {
  it("mounts and reads back all 5 corpus v1 scenarios with byte-identical Yjs and SPARQL graph parity", async () => {
    const sdk = new InMemoryNextGraphSdk();
    for (const scenario of CORPUS_SCENARIOS) {
      const scenarioDir = join(REPO_ROOT, "corpus", "v1", scenario);
      const yjsBytes = readFileSync(join(scenarioDir, "input.yjs"));
      const manifest = JSON.parse(
        readFileSync(join(scenarioDir, "expected.wcdoc", "manifest.json"), "utf-8"),
      ) as {
        readonly document_id: string;
        readonly title: string;
        readonly exported_at_utc: string | null;
      };

      const bridge = exportYjsToNextGraphBridge(yjsBytes, {
        documentId: manifest.document_id,
        title: manifest.title,
        exportedAtUtc: manifest.exported_at_utc,
      });

      const mounted = await mountBridgeToNextGraphSession(sdk, "sess-1", bridge, { crdt: "YXml" });
      expect(mounted.docNuri).toMatch(/^did:ng:/);
      expect(mounted.sparqlUpdate).toContain(`GRAPH <${mounted.docNuri}>`);
      expect(mounted.sparqlUpdate).toContain(bridge.envelope.document_iri);
      expect(sdk.getSparqlLog(mounted.docNuri).length).toBe(1);

      const readback = await exportNextGraphDocToInterchange(sdk, "sess-1", mounted.docNuri, {
        documentId: manifest.document_id,
        exportedAtUtc: manifest.exported_at_utc,
        expectedStateSha256: mounted.stateSha256,
        crdt: "YXml",
      });

      const direct = convertYjsToInterchange(yjsBytes, {
        documentId: manifest.document_id,
        title: manifest.title,
        exportedAtUtc: manifest.exported_at_utc,
      });
      expect(Buffer.from(readback.yjsStateBytes).equals(yjsBytes)).toBe(true);
      expect(readback.conversion.markdown).toBe(direct.markdown);
      expect(readback.conversion.manifest.source_state_sha256).toBe(mounted.stateSha256);
    }
  });

  it("refuses SPARQL injection via hostile NURIs and tampered bridge bundles before mounting", async () => {
    for (const bad of [
      "did:ng:o:ok> { } ; DROP ALL ; #",
      "did:ng:o:bad\nline",
      "https://example.org/doc\x00evil",
      "https://example.org/doc\x7fevil",
      "javascript:alert(1)",
      "",
      " did:ng:o:padded ",
    ]) {
      expect(() => validateNextGraphNuri(bad)).toThrow(/unsafe NextGraph NURI/i);
    }

    // Timeout must invoke already-registered unsubscribe and catch synchronous unsubscribe errors
    let unsubCalled = false;
    const silentSdk = new InMemoryNextGraphSdk();
    silentSdk.doc_subscribe = async () => () => {
      unsubCalled = true;
      throw new Error("sync unsubscribe boom");
    };
    await expect(
      exportNextGraphDocToInterchange(silentSdk, "sess-1", "did:ng:o:timeout_test", {
        timeoutMs: 20,
      }),
    ).rejects.toThrow(/Timed out after 20ms/i);
    expect(unsubCalled).toBe(true);

    // Oversized discrete Yjs state (> 16 MiB) must be refused before copying
    const hugeSdk = new InMemoryNextGraphSdk();
    hugeSdk.doc_subscribe = async (_repo, _sess, cb) => {
      queueMicrotask(() => cb({ V0: { State: { discrete: { YXml: new Uint8Array(16 * 1024 * 1024 + 1) } } } }));
      return () => undefined;
    };
    await expect(
      exportNextGraphDocToInterchange(hugeSdk, "sess-1", "did:ng:o:huge_test", { timeoutMs: 200 }),
    ).rejects.toThrow(/exceeds .* limit/i);

    const yjsBytes = readFileSync(
      join(REPO_ROOT, "corpus", "v1", "01-basic-structured", "input.yjs"),
    );
    const bridge = exportYjsToNextGraphBridge(yjsBytes, {
      documentId: "tamper-test",
      title: "Tamper",
      exportedAtUtc: "2026-12-13T12:00:00Z",
    });
    expect(() =>
      buildSparqlInsertFromBridge("did:ng:o:x> } ; DROP GRAPH <urn:a", bridge),
    ).toThrow(/unsafe NextGraph NURI/i);

    const forged = {
      ...bridge,
      envelope: {
        ...bridge.envelope,
        crdt: {
          ...bridge.envelope.crdt,
          state_sha256: "0".repeat(64),
        },
      },
    };
    const sdk = new InMemoryNextGraphSdk();
    await expect(mountBridgeToNextGraphSession(sdk, "sess-1", forged)).rejects.toThrow(
      /tampered bridge bundle/i,
    );

    // SPARQL breakout syntax inside forged ntriples (even with recomputed SHA-256) must be rejected
    const { createHash } = await import("node:crypto");
    const hostileRdf = "} } ; DROP ALL ; # .\n";
    const hostileRdfSha = createHash("sha256").update(Buffer.from(hostileRdf, "utf-8")).digest("hex");
    const forgedRdfBundle = {
      ntriples: hostileRdf,
      envelope: {
        ...bridge.envelope,
        rdf: {
          ...bridge.envelope.rdf,
          sha256: hostileRdfSha,
          byte_length: Buffer.byteLength(hostileRdf, "utf-8"),
          triple_count: 1,
        },
      },
    };
    let docCreateCalled = false;
    const guardSdk = new InMemoryNextGraphSdk();
    guardSdk.doc_create = async () => {
      docCreateCalled = true;
      return "did:ng:o:should_not_exist";
    };
    await expect(mountBridgeToNextGraphSession(guardSdk, "sess-1", forgedRdfBundle)).rejects.toThrow(
      /Invalid N-Triples statement/i,
    );
    expect(docCreateCalled).toBe(false);

    // SPARQL 1.1 §19.2 \u0022 codepoint-escape breakout MUST be refused before doc_create
    const escapeBreakout =
      '<urn:a:1> <urn:b:1> "\\u0022 . } } ; DROP ALL ; INSERT DATA { GRAPH <urn:x:1> { <urn:a:1> <urn:b:1> \\u0022" .\n';
    const escapeSha = createHash("sha256").update(Buffer.from(escapeBreakout, "utf-8")).digest("hex");
    const escapeBundle = {
      ntriples: escapeBreakout,
      envelope: {
        ...bridge.envelope,
        rdf: {
          ...bridge.envelope.rdf,
          sha256: escapeSha,
          byte_length: Buffer.byteLength(escapeBreakout, "utf-8"),
          triple_count: 1,
        },
      },
    };
    await expect(mountBridgeToNextGraphSession(guardSdk, "sess-1", escapeBundle)).rejects.toThrow(
      /Invalid N-Triples statement/i,
    );
    expect(docCreateCalled).toBe(false);

    // Syntactically valid but UNRELATED RDF graph (re-hashed) MUST be refused before doc_create
    const unrelatedRdf = '<urn:audit:s> <urn:audit:p> "forged metadata" .\n';
    const unrelatedSha = createHash("sha256")
      .update(Buffer.from(unrelatedRdf, "utf-8"))
      .digest("hex");
    const unrelatedBundle = {
      ntriples: unrelatedRdf,
      envelope: {
        ...bridge.envelope,
        rdf: {
          ...bridge.envelope.rdf,
          sha256: unrelatedSha,
          byte_length: Buffer.byteLength(unrelatedRdf, "utf-8"),
          triple_count: 1,
        },
      },
    };
    await expect(
      mountBridgeToNextGraphSession(guardSdk, "sess-1", unrelatedBundle),
    ).rejects.toThrow(/tampered bridge bundle/i);
    expect(docCreateCalled).toBe(false);

    // Header fetch timeout and async unsubscribe rejection must settle cleanly without unhandled rejection
    const hangHeaderSdk = new InMemoryNextGraphSdk();
    const mountedForHeader = await mountBridgeToNextGraphSession(hangHeaderSdk, "sess-1", bridge);
    hangHeaderSdk.doc_subscribe = async (_repo, _sess, cb) => {
      queueMicrotask(() => cb({ V0: { State: { discrete: { YXml: new Uint8Array(yjsBytes) } } } }));
      return async () => {
        throw new Error("async unsub error");
      };
    };
    hangHeaderSdk.fetch_header = () => new Promise(() => undefined);
    await expect(
      exportNextGraphDocToInterchange(hangHeaderSdk, "sess-1", mountedForHeader.docNuri, {
        timeoutMs: 25,
      }),
    ).rejects.toThrow(/Timed out after 25ms fetching NextGraph document header/i);
  });
});
