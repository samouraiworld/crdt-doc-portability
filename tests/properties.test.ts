/** Deterministic property-based tests (fast-check, fixed seed) for crdt-doc-portability. */

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";

import { BlockNoteEditor, blockToNode } from "@blocknote/core";
import Ajv2020 from "ajv/dist/2020.js";
import * as fc from "fast-check";
import { prosemirrorToYXmlFragment } from "y-prosemirror";
import * as Y from "yjs";
import { describe, expect, it } from "vitest";

import {
  convertYjsToInterchange,
  exportYjsToNextGraphBridge,
  importNextGraphBridgeToInterchange,
} from "../packages/converter/src/index.js";

const REPO_ROOT = resolve(import.meta.dirname, "..");
const ajv = new Ajv2020({ strict: true, allErrors: true });
const validateEnvelope = ajv.compile(
  JSON.parse(readFileSync(join(REPO_ROOT, "schemas", "nextgraph-envelope.schema.json"), "utf-8")),
);

const FC_OPTS = { seed: 20261213, numRuns: 50 } as const;

// Reuse a single headless BlockNote editor across property iterations for speed & determinism.
const HEADLESS_EDITOR = BlockNoteEditor.create({ _headless: true });

function makeBlocksYjs(blocks: readonly Record<string, unknown>[]): Uint8Array {
  const nodes = blocks.map((b) =>
    blockToNode(b as never, HEADLESS_EDITOR.pmSchema, HEADLESS_EDITOR.schema.styleSchema),
  );
  const group = HEADLESS_EDITOR.pmSchema.nodes["blockGroup"]!.create(null, nodes);
  const doc = HEADLESS_EDITOR.pmSchema.nodes["doc"]!.create(null, [group]);
  const ydoc = new Y.Doc();
  ydoc.clientID = 2026;
  prosemirrorToYXmlFragment(doc, ydoc.getXmlFragment("prosemirror"));
  return Y.encodeStateAsUpdate(ydoc);
}

const RAW_BIDI_OR_CTRL_RE =
  /[\x00-\x1f\x7f\u061C\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF]/;

const SAFE_TEXT_ARB = fc
  .string({ minLength: 1, maxLength: 40 })
  .filter((s) => !/[\uD800-\uDFFF]/.test(s) && s.trim().length > 0);

describe("deterministic property-based proofs (fast-check)", () => {
  it("preserves byte-identical Yjs, Markdown, and SHA-256 parity across NextGraph bridge round-trips", () => {
    fc.assert(
      fc.property(
        SAFE_TEXT_ARB,
        fc.array(SAFE_TEXT_ARB, { minLength: 1, maxLength: 4 }),
        fc.integer({ min: 1, max: 3 }),
        (title, paragraphs, headingLevel) => {
          const blocks: Record<string, unknown>[] = [
            {
              id: "h-1",
              type: "heading",
              props: {
                level: headingLevel,
                textColor: "default",
                backgroundColor: "default",
                textAlignment: "left",
              },
              content: [{ type: "text", text: paragraphs[0]!, styles: {} }],
              children: [],
            },
            ...paragraphs.map((text, idx) => ({
              id: `p-${idx + 1}`,
              type: "paragraph",
              props: {
                textColor: "default",
                backgroundColor: "default",
                textAlignment: "left",
              },
              content: [{ type: "text", text, styles: {} }],
              children: [],
            })),
          ];

          const yjsBytes = makeBlocksYjs(blocks);
          const exportedA = exportYjsToNextGraphBridge(yjsBytes, {
            documentId: "prop-doc-1",
            title,
            exportedAtUtc: "2026-12-13T12:00:00Z",
          });
          const exportedB = exportYjsToNextGraphBridge(yjsBytes, {
            documentId: "prop-doc-1",
            title,
            exportedAtUtc: "2026-12-13T12:00:00Z",
          });

          // Byte-for-byte determinism across identical exports
          expect(exportedA.ntriples).toBe(exportedB.ntriples);
          expect(JSON.stringify(exportedA.envelope)).toBe(JSON.stringify(exportedB.envelope));
          expect(validateEnvelope(exportedA.envelope)).toBe(true);

          // Exact cryptographic & CRDT round-trip parity
          const imported = importNextGraphBridgeToInterchange(exportedA);
          const direct = convertYjsToInterchange(yjsBytes, {
            documentId: "prop-doc-1",
            title,
            exportedAtUtc: "2026-12-13T12:00:00Z",
          });
          expect(Buffer.from(imported.yjsStateBytes).equals(yjsBytes)).toBe(true);
          expect(imported.conversion.markdown).toBe(direct.markdown);
          expect(imported.conversion.manifest.source_state_sha256).toBe(
            direct.manifest.source_state_sha256,
          );
        },
      ),
      FC_OPTS,
    );
  });

  it("neutralizes arbitrary unsafe, entity-encoded, or control-obfuscated URL schemes", () => {
    const unsafeHrefArb = fc.oneof(
      fc.constantFrom(
        "javascript:alert(1)",
        "JAVASCRIPT:alert(1)",
        "javascript&#58;alert(1)",
        "javascript&#x3a;alert(1)",
        "javascript&colon;alert(1)",
        "vbscript:msgbox(1)",
        "data:text/html,<script>alert(1)</script>",
        "//evil.example/phish",
        "java%0ascript:alert(1)",
        "https://example.org/ok&#58;x",
      ),
      fc
        .tuple(
          fc.constantFrom("javascript", "vbscript", "data"),
          fc.constantFrom(":", "&#58;", "&#x3a;", "&#X3A;", "&colon;"),
          fc.stringMatching(/^[a-z0-9()]{1,12}$/),
        )
        .map(([scheme, sep, payload]) => `${scheme}${sep}${payload}`),
    );

    fc.assert(
      fc.property(unsafeHrefArb, (href) => {
        const yjsBytes = makeBlocksYjs([
          {
            id: "u-1",
            type: "paragraph",
            props: { textColor: "default", backgroundColor: "default", textAlignment: "left" },
            content: [
              {
                type: "link",
                href,
                content: [{ type: "text", text: "ClickMe", styles: {} }],
              },
            ],
            children: [],
          },
        ]);
        const res = convertYjsToInterchange(yjsBytes, {
          documentId: "url-prop",
          title: "URL Guard",
        });
        expect(res.markdown).not.toContain("](javascript");
        expect(res.markdown).not.toContain("](vbscript");
        expect(res.markdown).not.toContain("](data:");
        expect(res.markdown).not.toContain("](//evil.example");
        expect(res.markdown).not.toMatch(/\]\([^)]*&#/);
        expect(
          res.lossReport.events.some((e) => e.code === "UNSAFE_URL_SCHEME"),
        ).toBe(true);
      }),
      FC_OPTS,
    );
  });

  it("escapes all Unicode bidi/zero-width/control characters in W3C RDF 1.1 N-Triples", () => {
    const bidiChars = [
      "\u061C",
      "\u200B",
      "\u200C",
      "\u200D",
      "\u200E",
      "\u200F",
      "\u202A",
      "\u202E",
      "\u2060",
      "\u2066",
      "\u2069",
      "\uFEFF",
      "\r",
      "\n",
      "\t",
      '"',
      "\\",
    ];
    const adversarialTitleArb = fc
      .tuple(
        fc.stringMatching(/^[A-Za-z0-9 ]{1,12}$/),
        fc.array(fc.constantFrom(...bidiChars), { minLength: 1, maxLength: 6 }),
        fc.stringMatching(/^[A-Za-z0-9 ]{1,12}$/),
      )
      .map(([a, mid, b]) => `${a}${mid.join("")}${b}`);

    const baseYjs = makeBlocksYjs([
      {
        id: "p-1",
        type: "paragraph",
        props: { textColor: "default", backgroundColor: "default", textAlignment: "left" },
        content: [{ type: "text", text: "hello", styles: {} }],
        children: [],
      },
    ]);

    fc.assert(
      fc.property(adversarialTitleArb, (title) => {
        const exported = exportYjsToNextGraphBridge(baseYjs, {
          documentId: "rdf-prop",
          title,
          exportedAtUtc: "2026-12-13T12:00:00Z",
        });

        const lines = exported.ntriples.split("\n").filter((l) => l.length > 0);
        expect(lines.length).toBe(exported.envelope.rdf.triple_count);
        for (const line of lines) {
          expect(line.endsWith(" .")).toBe(true);
          expect(RAW_BIDI_OR_CTRL_RE.test(line)).toBe(false);
        }

        const expectedRdfSha = createHash("sha256")
          .update(Buffer.from(exported.ntriples, "utf-8"))
          .digest("hex");
        expect(exported.envelope.rdf.sha256).toBe(expectedRdfSha);
      }),
      FC_OPTS,
    );
  });

  it("never emits raw HTML AST nodes across arbitrary prose, inline code, newlines, and styles", async () => {
    const { unified } = await import("unified");
    const { default: remarkParse } = await import("remark-parse");
    const { default: remarkGfm } = await import("remark-gfm");
    const parser = unified().use(remarkParse).use(remarkGfm);

    const hasHtmlAst = (node: { type?: string; children?: unknown[] }): boolean =>
      node.type === "html" ||
      (Array.isArray(node.children) &&
        node.children.some((c) => hasHtmlAst(c as { type?: string; children?: unknown[] })));

    const hostileProseArb = fc.tuple(
      fc.constantFrom("<script>alert(1)</script>", "<img src=x onerror=1>", "<svg/onload=1>", "<div>x</div>"),
      fc.constantFrom("", "\n", "\r", "\r\n", "\n\n"),
      fc.stringMatching(/^[a-z]{1,8}$/),
      fc.record({
        code: fc.boolean(),
        bold: fc.boolean(),
        italic: fc.boolean(),
      }),
    );

    fc.assert(
      fc.property(hostileProseArb, ([htmlPayload, sep, slug, styles]) => {
        const activeStyles: Record<string, boolean> = {};
        if (styles.code) activeStyles["code"] = true;
        if (styles.bold) activeStyles["bold"] = true;
        if (styles.italic) activeStyles["italic"] = true;
        const yjsBytes = makeBlocksYjs([
          {
            id: "h-prose",
            type: "paragraph",
            props: { textColor: "default", backgroundColor: "default", textAlignment: "left" },
            content: [
              {
                type: "text",
                text: `prefix${sep}${htmlPayload} ![px](https://evil.test/${slug}.png)`,
                styles: activeStyles,
              },
            ],
            children: [],
          },
        ]);
        const res = convertYjsToInterchange(yjsBytes, {
          documentId: "prose-prop",
          title: "Prose Guard",
        });
        const tree = parser.parse(res.markdown) as { type?: string; children?: unknown[] };
        expect(hasHtmlAst(tree)).toBe(false);
        if (!styles.code) {
          expect(res.markdown).toContain("&lt;");
          expect(res.markdown).toContain("\\!\\[px\\]");
        }
      }),
      FC_OPTS,
    );
  });

  it("rejects lone UTF-16 high and low surrogates in RDF N-Triples literals and detects envelope crdt.state_sha256 tampering", () => {
    const baseYjs = makeBlocksYjs([
      {
        id: "surr-1",
        type: "paragraph",
        props: { textColor: "default", backgroundColor: "default", textAlignment: "left" },
        content: [{ type: "text", text: "surrogate check", styles: {} }],
        children: [],
      },
    ]);

    // Lone high and lone low surrogates must always fail closed
    fc.assert(
      fc.property(
        fc.oneof(
          fc.integer({ min: 0xd800, max: 0xdbff }).map((cp) => `pre${String.fromCharCode(cp)}post`),
          fc.integer({ min: 0xdc00, max: 0xdfff }).map((cp) => `pre${String.fromCharCode(cp)}post`),
        ),
        (badTitle) => {
          expect(() =>
            exportYjsToNextGraphBridge(baseYjs, {
              documentId: "surr-doc",
              title: badTitle,
              exportedAtUtc: "2026-12-13T12:00:00Z",
            }),
          ).toThrow(/lone (high|low) surrogate/i);
        },
      ),
      FC_OPTS,
    );

    // Mutating ONLY envelope.crdt.state_sha256 (while manifest.source_state_sha256 stays valid) must fail
    const clean = exportYjsToNextGraphBridge(baseYjs, {
      documentId: "sha-doc",
      title: "SHA Check",
      exportedAtUtc: "2026-12-13T12:00:00Z",
    });
    const forgedSha = clean.envelope.crdt.state_sha256.startsWith("0")
      ? `1${clean.envelope.crdt.state_sha256.slice(1)}`
      : `0${clean.envelope.crdt.state_sha256.slice(1)}`;
    const tampered = {
      ...clean,
      envelope: {
        ...clean.envelope,
        crdt: {
          ...clean.envelope.crdt,
          state_sha256: forgedSha,
        },
      },
    };
    expect(() => importNextGraphBridgeToInterchange(tampered)).toThrow(/digest mismatch/i);
  });
});
