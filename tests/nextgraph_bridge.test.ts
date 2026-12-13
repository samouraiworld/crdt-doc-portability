/** Tests for the NextGraph local-first CRDT + RDF N-Triples bridge (wc.nextgraph.bridge.v0.1). */

import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import Ajv2020 from "ajv/dist/2020.js";
import { describe, expect, it } from "vitest";

import {
  exportYjsToNextGraphBridge,
  importNextGraphBridgeToInterchange,
  readNextGraphBridgeBundle,
  verifyInterchangeBundle,
  writeInterchangeBundle,
  writeNextGraphBridgeBundle,
  type CommentThread,
  type ResolvedAttachment,
} from "../packages/converter/src/index.js";

const REPO_ROOT = resolve(import.meta.dirname, "..");
const CORPUS_V1 = join(REPO_ROOT, "corpus", "v1");

const ajv = new Ajv2020({ strict: true, allErrors: true });
const nextGraphSchema = JSON.parse(
  readFileSync(join(REPO_ROOT, "schemas", "nextgraph-envelope.schema.json"), "utf-8"),
);
const validateEnvelope = ajv.compile(nextGraphSchema);

const CORPUS_SCENARIOS = [
  "01-basic-structured",
  "02-tables-and-layout",
  "03-attachments-and-media",
  "04-comments-and-annotations",
  "05-unknown-and-adversarial",
] as const;

describe("NextGraph local-first CRDT + RDF N-Triples bridge", () => {
  it("round-trips all 5 corpus v1 scenarios with byte-identical interchange parity and schema compliance", () => {
    const tmp = mkdtempSync(join(tmpdir(), "wcdoc-ng-roundtrip-"));
    try {
      for (const scenario of CORPUS_SCENARIOS) {
        const scenarioDir = join(CORPUS_V1, scenario);
        const yjsBytes = readFileSync(join(scenarioDir, "input.yjs"));
        const expectedDir = join(scenarioDir, "expected.wcdoc");
        const expectedManifest = JSON.parse(
          readFileSync(join(expectedDir, "manifest.json"), "utf-8"),
        ) as {
          readonly document_id: string;
          readonly title: string;
          readonly exported_at_utc: string | null;
          readonly attachments: readonly {
            readonly id: string;
            readonly original_name: string;
            readonly media_type: string;
            readonly relative_path: string;
          }[];
        };

        const commentsPath = join(scenarioDir, "input.comments.json");
        let comments: readonly CommentThread[] = [];
        if (existsSync(commentsPath)) {
          const parsed = JSON.parse(readFileSync(commentsPath, "utf-8")) as {
            readonly threads: readonly CommentThread[];
          };
          comments = parsed.threads;
        }

        const attById = new Map<string, ResolvedAttachment>();
        const attByName = new Map<string, ResolvedAttachment>();
        const nameCounts = new Map<string, number>();
        for (const att of expectedManifest.attachments) {
          nameCounts.set(att.original_name, (nameCounts.get(att.original_name) ?? 0) + 1);
        }
        for (const att of expectedManifest.attachments) {
          const blob = readFileSync(join(expectedDir, att.relative_path));
          const resolved: ResolvedAttachment = {
            id: att.id,
            originalName: att.original_name,
            mediaType: att.media_type,
            bytes: blob,
          };
          attById.set(att.id, resolved);
          if (nameCounts.get(att.original_name) === 1) {
            attByName.set(att.original_name, resolved);
          }
        }

        const exported = exportYjsToNextGraphBridge(yjsBytes, {
          documentId: expectedManifest.document_id,
          title: expectedManifest.title,
          exportedAtUtc: expectedManifest.exported_at_utc,
          comments,
          // Test-only fixture salt matching the frozen corpus/v1/03-comments-and-anchors golden snapshot.
          ...(comments.length > 0 ? { pseudonymSalt: "wc-doc-default-pseudonym-salt" } : {}),
          ...(attById.size > 0
            ? {
                attachmentResolver: (urlOrId: string) => {
                  const direct = attById.get(urlOrId);
                  if (direct) return direct;
                  for (const seg of urlOrId.split("/")) {
                    const bySeg = attById.get(seg);
                    if (bySeg) return bySeg;
                  }
                  return attByName.get(urlOrId) ?? attByName.get(urlOrId.split("/").pop() ?? "") ?? null;
                },
              }
            : {}),
        });

        const valid = validateEnvelope(exported.envelope);
        expect(valid, JSON.stringify(validateEnvelope.errors)).toBe(true);
        expect(exported.envelope.rdf.triple_count).toBeGreaterThanOrEqual(9);

        // Write to disk, read back, and import into a fresh .wcdoc bundle.
        const ngDir = join(tmp, `${scenario}.ngdoc`);
        writeNextGraphBridgeBundle(ngDir, exported);
        const reloaded = readNextGraphBridgeBundle(ngDir);
        const imported = importNextGraphBridgeToInterchange(reloaded);

        expect(Buffer.from(imported.yjsStateBytes).equals(yjsBytes)).toBe(true);
        const rebuiltDir = join(tmp, `${scenario}.wcdoc`);
        writeInterchangeBundle(rebuiltDir, imported.conversion);
        const verified = verifyInterchangeBundle(rebuiltDir);

        expect(verified.source_state_sha256).toBe(exported.envelope.crdt.state_sha256);
        for (const file of [
          "document.md",
          "anchors.json",
          "comments.json",
          "loss-report.json",
        ] as const) {
          expect(readFileSync(join(rebuiltDir, file), "utf-8")).toBe(
            readFileSync(join(expectedDir, file), "utf-8"),
          );
        }
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("escapes quotes, newlines, backslashes, and Unicode bidi overrides in RDF N-Triples", () => {
    const yjsBytes = readFileSync(join(CORPUS_V1, "01-basic-structured", "input.yjs"));
    const hostileTitle = 'Report "Alpha"\n<urn:spoof> <urn:p> "injected" .\r\t\\\u202E\u061C\u200Bevil';
    const bundle = exportYjsToNextGraphBridge(yjsBytes, {
      documentId: "doc-hostile-nt",
      title: hostileTitle,
    });

    const lines = bundle.ntriples.trimEnd().split("\n");
    expect(lines.length).toBe(bundle.envelope.rdf.triple_count);
    // Every N-Triple line must start with our content-addressed URN and end with " .".
    for (const line of lines) {
      expect(line.startsWith("<urn:wcdoc:")).toBe(true);
      expect(line.endsWith(" .")).toBe(true);
    }
    expect(bundle.ntriples).not.toContain("\u202E");
    expect(bundle.ntriples).not.toContain("\u061C");
    expect(bundle.ntriples).not.toContain("\u200B");
    expect(bundle.ntriples).toContain("\\u202E\\u061C\\u200B");
    expect(bundle.ntriples).toContain('\\"Alpha\\"\\n');

    // Still round-trips cleanly.
    const imported = importNextGraphBridgeToInterchange(bundle);
    expect(imported.conversion.manifest.title).toBe(hostileTitle);

    // Lone UTF-16 surrogates are rejected before export to preserve UTF-8 round-trip determinism.
    expect(() =>
      exportYjsToNextGraphBridge(yjsBytes, {
        documentId: "doc-surrogate",
        title: "Bad \uD800 surrogate",
      }),
    ).toThrow(/lone high surrogate/i);
  });

  it("rejects forged loss_report events and tampered interchange_manifest metadata", () => {
    const yjsBytes = readFileSync(join(CORPUS_V1, "01-basic-structured", "input.yjs"));
    const bundle = exportYjsToNextGraphBridge(yjsBytes, {
      documentId: "doc-loss-tamper",
      title: "Loss Tamper Check",
    });

    const forgedLoss = {
      ...bundle.envelope.loss_report,
      summary: {
        ...bundle.envelope.loss_report.summary,
        fidelity_ratio: "0.0000",
      },
    };
    const forgedLossBytes = Buffer.from(`${JSON.stringify(forgedLoss, null, 2)}\n`, "utf-8");
    const forgedManifest = {
      ...bundle.envelope.interchange_manifest,
      files: {
        ...bundle.envelope.interchange_manifest.files,
        "loss-report.json": {
          sha256: createHash("sha256").update(forgedLossBytes).digest("hex"),
          byte_length: forgedLossBytes.byteLength,
        },
      },
    };
    expect(() =>
      importNextGraphBridgeToInterchange({
        envelope: {
          ...bundle.envelope,
          loss_report: forgedLoss,
          interchange_manifest: forgedManifest,
        },
        ntriples: bundle.ntriples,
      }),
    ).toThrow(/loss_report summary diverges/i);
  });

  it("rejects tampered Yjs CRDT payload, tampered RDF graph, malformed base64, and symlinked disk files", () => {
    const yjsBytes = readFileSync(join(CORPUS_V1, "01-basic-structured", "input.yjs"));
    const bundle = exportYjsToNextGraphBridge(yjsBytes, {
      documentId: "doc-tamper",
      title: "Tamper Check",
    });

    // 1. Tampered RDF graph.nt
    expect(() =>
      importNextGraphBridgeToInterchange({
        envelope: bundle.envelope,
        ntriples: `${bundle.ntriples}<urn:evil> <urn:p> "x" .\n`,
      }),
    ).toThrow(/digest mismatch/i);

    // 2. Tampered Yjs base64 payload
    const flipped = Buffer.from(yjsBytes);
    flipped[0] = (flipped[0]! ^ 0xff) & 0xff;
    expect(() =>
      importNextGraphBridgeToInterchange({
        envelope: {
          ...bundle.envelope,
          crdt: {
            ...bundle.envelope.crdt,
            state_base64: flipped.toString("base64"),
          },
        },
        ntriples: bundle.ntriples,
      }),
    ).toThrow(/digest mismatch/i);

    // 3. Non-canonical base64 rejected
    expect(() =>
      importNextGraphBridgeToInterchange({
        envelope: {
          ...bundle.envelope,
          crdt: {
            ...bundle.envelope.crdt,
            state_base64: "!!!not-base64!!!",
          },
        },
        ntriples: bundle.ntriples,
      }),
    ).toThrow(/Invalid canonical base64/i);

    // 4. Symlinked graph.nt on disk rejected
    const tmp = mkdtempSync(join(tmpdir(), "wcdoc-ng-symlink-"));
    try {
      const ngDir = join(tmp, "bundle.ngdoc");
      writeNextGraphBridgeBundle(ngDir, bundle);
      const outside = join(tmp, "outside.nt");
      writeFileSync(outside, bundle.ntriples);
      rmSync(join(ngDir, "graph.nt"));
      symlinkSync(outside, join(ngDir, "graph.nt"));
      expect(() => readNextGraphBridgeBundle(ngDir)).toThrow(/not a regular non-symlink/i);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});
