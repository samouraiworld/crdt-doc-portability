import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { BlockNoteEditor, blockToNode } from "@blocknote/core";
import { prosemirrorToYXmlFragment } from "y-prosemirror";
import * as Y from "yjs";
import { describe, expect, it } from "vitest";

import {
  convertYjsToInterchange,
  verifyInterchangeBundle,
  writeInterchangeBundle,
} from "../packages/converter/src/bundle_writer.js";
import { loadBlockNoteFromYjs, YjsLoadError } from "../packages/converter/src/yjs_loader.js";

function makeBlocksYjs(blocks: readonly Record<string, unknown>[]): Uint8Array {
  const editor = BlockNoteEditor.create({ _headless: true });
  const nodes = blocks.map((b) =>
    blockToNode(b as never, editor.pmSchema, editor.schema.styleSchema),
  );
  const group = editor.pmSchema.nodes["blockGroup"]!.create(null, nodes);
  const doc = editor.pmSchema.nodes["doc"]!.create(null, [group]);
  const ydoc = new Y.Doc();
  ydoc.clientID = 1001;
  prosemirrorToYXmlFragment(doc, ydoc.getXmlFragment("prosemirror"));
  return Y.encodeStateAsUpdate(ydoc);
}

describe("security defenses and Yjs resource guards", () => {
  it("neutralizes unsafe/protocol-relative/malformed URLs, escapes literal image syntax, strips U+061C/U+202E, and keeps safe relative paths", () => {
    const bytes = makeBlocksYjs([
      {
        id: "sec-1",
        type: "paragraph",
        props: { textColor: "default", backgroundColor: "default", textAlignment: "left" },
        content: [
          {
            type: "link",
            href: "java%0ascript:alert(1)",
            content: [{ type: "text", text: "EvilJS", styles: {} }],
          },
          { type: "text", text: " ", styles: {} },
          {
            type: "link",
            href: "//evil.example/tracker",
            content: [{ type: "text", text: "ProtoRel", styles: {} }],
          },
          { type: "text", text: " ", styles: {} },
          {
            type: "link",
            href: "https://example.org/%ZZbad",
            content: [{ type: "text", text: "BadPct", styles: {} }],
          },
          { type: "text", text: " ", styles: {} },
          {
            type: "link",
            href: "docs/guide.md",
            content: [{ type: "text", text: "SafeRel", styles: {} }],
          },
          {
            type: "text",
            text: " Literal ![pixel](https://evil.test/p.png) \u061C\u202E <img src=x>",
            styles: {},
          },
        ],
        children: [],
      },
    ]);

    const res = convertYjsToInterchange(bytes, { documentId: "sec-doc", title: "Sec" });
    expect(res.markdown).not.toContain("javascript:");
    expect(res.markdown).not.toContain("//evil.example");
    expect(res.markdown).not.toContain("%ZZbad");
    expect(res.markdown).toContain("[SafeRel](docs/guide.md)");
    // Literal remote image syntax in prose is escaped so it cannot render an active image
    expect(res.markdown).toContain("\\!\\[pixel\\]");
    expect(res.markdown).not.toContain("\u061C");
    expect(res.markdown).not.toContain("\u202E");
    expect(res.markdown).toContain("&lt;img");

    const codes = res.lossReport.events.map((e) => e.code);
    expect(codes).toContain("UNSAFE_URL_SCHEME");
    expect(codes).toContain("BIDI_CONTROL_PRESENT");
  });

  it("sanitizes code language fence injection, preserves blank lines inside code blocks, and avoids HTML-escaping inline code", () => {
    const bytes = makeBlocksYjs([
      {
        id: "p-inline",
        type: "paragraph",
        props: { textColor: "default", backgroundColor: "default", textAlignment: "left" },
        content: [{ type: "text", text: "a < b && c > d", styles: { code: true } }],
        children: [],
      },
      {
        id: "code-1",
        type: "codeBlock",
        props: { language: "ts\n![evil](https://evil.test/x.png)" },
        content: [{ type: "text", text: "line1\n\n\nline4", styles: {} }],
        children: [],
      },
    ]);

    const res = convertYjsToInterchange(bytes, { documentId: "code-doc", title: "Code" });
    expect(res.markdown).toContain("`a < b && c > d`");
    expect(res.markdown).not.toContain("evil.test");
    expect(res.markdown).toContain("line1\n\n\nline4");
    expect(res.lossReport.events.some((e) => e.code === "CODE_LANGUAGE_SANITIZED")).toBe(true);

    // Verify anchors.json line ranges match actual lines in document.md exactly
    const mdLines = res.markdown.split("\n");
    const codeAnchor = res.anchors.anchors.find((a) => a.block_id === "code-1")!;
    expect(mdLines[codeAnchor.markdown_line_start - 1]).toBe("```");
    expect(mdLines[codeAnchor.markdown_line_end - 1]).toBe("```");
  });

  it("blocks traversal attachments before calling resolver and strips private comment fields", () => {
    let resolverCalled = false;
    const bytes = makeBlocksYjs([
      {
        id: "img-trav",
        type: "image",
        props: { url: "../../etc/passwd.png", caption: "x", name: "passwd.png" },
        content: undefined,
        children: [],
      },
    ]);

    // Exporting pseudonymized comments without caller-supplied secret salt MUST fail closed (GDPR Art. 4(5))
    expect(() =>
      convertYjsToInterchange(bytes, {
        documentId: "trav-doc",
        title: "Trav",
        comments: [
          {
            thread_id: "t-no-salt",
            block_id: "img-trav",
            utf16_start: 0,
            utf16_end: 5,
            resolved: false,
            messages: [
              {
                message_id: "m0",
                author_ref: "alice@example.org",
                created_at_utc: "2026-12-13T10:00:00Z",
                body: "hi",
              },
            ],
          },
        ],
      }),
    ).toThrow(/GDPR Art\. 4\(5\)/);

    const res = convertYjsToInterchange(bytes, {
      documentId: "trav-doc",
      title: "Trav",
      pseudonymSalt: "test-secret-pseudonym-salt-32bytes!",
      attachmentResolver: () => {
        resolverCalled = true;
        return null;
      },
      comments: [
        {
          thread_id: "t1",
          block_id: "img-trav",
          utf16_start: 0,
          utf16_end: 5,
          resolved: false,
          messages: [
            {
              message_id: "m1",
              author_ref: "alice@example.org",
              created_at_utc: "2026-12-13T10:00:00Z",
              body: "hi",
              // @ts-expect-error extra private field must be stripped
              secret_email: "leak@example.org",
            },
          ],
        },
        {
          thread_id: "t-bad-range",
          block_id: "img-trav",
          utf16_start: 10,
          utf16_end: 2,
          resolved: false,
          messages: [],
        },
      ],
    });
    expect(resolverCalled).toBe(false);
    expect(res.comments.threads.length).toBe(1);
    expect(JSON.stringify(res.comments)).not.toContain("secret_email");
    expect(res.lossReport.sidecar_summary.orphan_anchors).toBe(1);
  });

  it("enforces INPUT_SIZE_EXCEEDED, INVALID_YJS_UPDATE, FRAGMENT_NOT_FOUND, and INCOMPLETE_YJS_STATE", () => {
    const big = new Uint8Array(64);
    try {
      loadBlockNoteFromYjs(big, { maxInputBytes: 32 });
      expect.unreachable();
    } catch (err) {
      expect((err as YjsLoadError).code).toBe("INPUT_SIZE_EXCEEDED");
    }

    const corrupt = new Uint8Array([0xff, 0xff, 0xff, 0xff, 0xff]);
    try {
      loadBlockNoteFromYjs(corrupt);
      expect.unreachable();
    } catch (err) {
      expect((err as YjsLoadError).code).toBe("INVALID_YJS_UPDATE");
    }

    const emptyDoc = new Y.Doc();
    emptyDoc.getText("other").insert(0, "hello");
    try {
      loadBlockNoteFromYjs(Y.encodeStateAsUpdate(emptyDoc), { fragmentName: "prosemirror" });
      expect.unreachable();
    } catch (err) {
      expect((err as YjsLoadError).code).toBe("FRAGMENT_NOT_FOUND");
    }

    const d = new Y.Doc();
    d.clientID = 42;
    d.getXmlFragment("prosemirror").insert(0, [new Y.XmlText("first")]);
    const sv1 = Y.encodeStateVector(d);
    d.getXmlFragment("prosemirror").insert(1, [new Y.XmlText("second")]);
    try {
      loadBlockNoteFromYjs(Y.encodeStateAsUpdate(d, sv1));
      expect.unreachable();
    } catch (err) {
      expect((err as YjsLoadError).code).toBe("INCOMPLETE_YJS_STATE");
    }
  });

  it("enforces atomic bundle writes and rejects tampered files, symlinks, and arbitrary manifest.files keys", () => {
    const tmp = mkdtempSync(join(tmpdir(), "wcdoc-sec-"));
    try {
      const yjs = makeBlocksYjs([
        {
          id: "p1",
          type: "paragraph",
          props: { textColor: "default", backgroundColor: "default", textAlignment: "left" },
          content: [{ type: "text", text: "Atomic write test", styles: {} }],
          children: [],
        },
      ]);
      const res = convertYjsToInterchange(yjs, { documentId: "atom-1", title: "Atomic" });
      const bundleDir = join(tmp, "out.wcdoc");
      writeInterchangeBundle(bundleDir, res);

      expect(() => writeInterchangeBundle(bundleDir, res)).toThrow();
      expect(verifyInterchangeBundle(bundleDir).document_id).toBe("atom-1");

      // Injecting arbitrary key into manifest.files MUST fail closed
      const manPath = join(bundleDir, "manifest.json");
      const origMan = readFileSync(manPath, "utf-8");
      const mutated = JSON.parse(origMan);
      mutated.files["../outside.txt"] = mutated.files["document.md"];
      writeFileSync(manPath, JSON.stringify(mutated));
      expect(() => verifyInterchangeBundle(bundleDir)).toThrow(/inventory mismatch/);
      writeFileSync(manPath, origMan);

      // Tampering document.md fails SHA-256 verification
      const docPath = join(bundleDir, "document.md");
      const original = readFileSync(docPath, "utf-8");
      writeFileSync(docPath, `${original}tampered\n`);
      expect(() => verifyInterchangeBundle(bundleDir)).toThrow(/Digest mismatch/);

      // Replacing document.md with symlink MUST fail
      const target = join(tmp, "real-doc.md");
      writeFileSync(target, original);
      unlinkSync(docPath);
      symlinkSync(target, docPath);
      expect(() => verifyInterchangeBundle(bundleDir)).toThrow(/non-symlink/);

      // Symlinked attachments dir MUST fail when attachments are declared
      const attYjs = makeBlocksYjs([
        {
          id: "att-1",
          type: "file",
          props: { url: "doc-1", name: "report.txt", caption: "" },
          content: undefined,
          children: [],
        },
      ]);
      const attRes = convertYjsToInterchange(attYjs, {
        documentId: "att-sym",
        title: "AttSymlink",
        attachmentResolver: () => ({
          id: "doc-1",
          originalName: "report.txt",
          mediaType: "text/plain",
          bytes: Buffer.from("hello attachment", "utf-8"),
        }),
      });
      const badBundle = join(tmp, "sym-att.wcdoc");
      writeInterchangeBundle(badBundle, attRes);
      const outside = join(tmp, "outside-att");
      mkdirSync(outside);
      rmSync(join(badBundle, "attachments"), { recursive: true, force: true });
      symlinkSync(outside, join(badBundle, "attachments"));
      expect(() => verifyInterchangeBundle(badBundle)).toThrow(/non-symlink/);

      // Undeclared extra file in bundle root MUST fail closed
      const cleanBundle = join(tmp, "extra-file.wcdoc");
      writeInterchangeBundle(cleanBundle, res);
      writeFileSync(join(cleanBundle, "rogue.txt"), "unverified");
      expect(() => verifyInterchangeBundle(cleanBundle)).toThrow(/Undeclared file/);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("neutralizes HTML entity URL schemes, hostile media block IDs, and preserves unknown Yjs blocks", () => {
    // 1. HTML character reference in URL destination (javascript&#58;alert(1)) must not emit a link
    const entityLinkYjs = makeBlocksYjs([
      {
        id: "blk-entity-url",
        type: "paragraph",
        props: { textColor: "default", backgroundColor: "default", textAlignment: "left" },
        content: [
          {
            type: "link",
            href: "javascript&#58;alert(1)",
            content: [{ type: "text", text: "Click", styles: {} }],
          },
        ],
        children: [],
      },
      {
        id: "evil] ![pixel](https://attacker.example/p.png) [",
        type: "image",
        props: { url: "https://attacker.example/remote.png", caption: "", name: "" },
        content: undefined,
        children: [],
      },
    ]);
    const res = convertYjsToInterchange(entityLinkYjs, {
      documentId: "sec-entity-id",
      title: "Entity & ID Defense",
    });
    expect(res.markdown).not.toContain("](javascript");
    expect(res.markdown).not.toContain("![pixel](");
    expect(res.lossReport.events.some((e) => e.code === "UNSAFE_URL_SCHEME")).toBe(true);

    // 2. Custom/unknown Yjs block inside blockContainer must trigger UNKNOWN_BLOCK_TYPE, not silent 10000 fidelity
    const customDoc = new Y.Doc();
    customDoc.clientID = 777;
    const frag = customDoc.getXmlFragment("prosemirror");
    const group = new Y.XmlElement("blockGroup");
    const container = new Y.XmlElement("blockContainer");
    container.setAttribute("id", "blk-custom-1");
    const customEl = new Y.XmlElement("vendorCallout");
    const txt = new Y.XmlText();
    txt.insert(0, "Important vendor callout body");
    customEl.insert(0, [txt]);
    container.insert(0, [customEl]);
    group.insert(0, [container]);
    frag.insert(0, [group]);

    const customRes = convertYjsToInterchange(Y.encodeStateAsUpdate(customDoc), {
      documentId: "sec-custom-block",
      title: "Custom Block Preservation",
    });
    expect(customRes.markdown).toContain("Important vendor callout body");
    expect(customRes.lossReport.summary.fidelity_bps).toBeLessThan(10000);
    expect(customRes.lossReport.events.some((e) => e.code === "UNKNOWN_BLOCK_TYPE")).toBe(true);
  });

  it("blocks raw HTML injection via multiline/CR inline code spans, prose block markers, and Yjs V2 RLE bombs", async () => {
    const { unified } = await import("unified");
    const { default: remarkParse } = await import("remark-parse");
    const { default: remarkGfm } = await import("remark-gfm");
    const encoding = await import("lib0/encoding");

    // 1. P0 regression: multiline & lone-CR inline code spans MUST NOT emit any remark `html` AST node
    const hostileCodeYjs = makeBlocksYjs([
      {
        id: "p-code-nl",
        type: "paragraph",
        props: { textColor: "default", backgroundColor: "default", textAlignment: "left" },
        content: [
          {
            type: "text",
            text: "x\n<script>alert(1)</script>\n\n<div>boom</div>",
            styles: { code: true },
          },
        ],
        children: [],
      },
      {
        id: "h-code-cr",
        type: "heading",
        props: { level: 2, textColor: "default", backgroundColor: "default", textAlignment: "left" },
        content: [
          {
            type: "text",
            text: "a\r<img src=https://attacker.invalid/p.png>",
            styles: { code: true },
          },
        ],
        children: [],
      },
      {
        id: "p-prose-heading",
        type: "paragraph",
        props: { textColor: "default", backgroundColor: "default", textAlignment: "left" },
        content: [
          { type: "text", text: "# Fake heading\n1. Fake list\nName | Count\n---|---", styles: {} },
        ],
        children: [],
      },
      {
        id: "p-adj-code",
        type: "paragraph",
        props: { textColor: "default", backgroundColor: "default", textAlignment: "left" },
        content: [
          { type: "text", text: "a", styles: { code: true, textColor: "red" } },
          { type: "text", text: "<script>alert(1)</script>", styles: { code: true, textColor: "blue" } },
        ],
        children: [],
      },
    ]);
    const res = convertYjsToInterchange(hostileCodeYjs, {
      documentId: "p0-inline-code",
      title: "Inline Code Safety",
    });
    const tree = unified().use(remarkParse).use(remarkGfm).parse(res.markdown);
    const hasHtmlNode = (node: { type?: string; children?: unknown[] }): boolean =>
      node.type === "html" ||
      (Array.isArray(node.children) &&
        node.children.some((c) => hasHtmlNode(c as { type?: string; children?: unknown[] })));
    expect(hasHtmlNode(tree as { type?: string; children?: unknown[] })).toBe(false);
    expect(res.lossReport.events.some((e) => e.code === "INLINE_CODE_NEWLINE_NORMALIZED")).toBe(
      true,
    );
    // Prose "# Fake heading" & "Name | Count\n---|---" must NOT become heading/table nodes
    const headingNodes = (tree.children as Array<{ type: string }>).filter(
      (n) => n.type === "heading",
    );
    expect(headingNodes.length).toBe(1); // Only the real h-code-cr heading
    const tableNodes = (tree.children as Array<{ type: string }>).filter(
      (n) => n.type === "table",
    );
    expect(tableNodes.length).toBe(0);

    // 2. P1 regression: compact Yjs V2 RLE bombs (both 1st client & 2nd client) MUST be rejected BEFORE V8 allocation
    const enc = encoding.createEncoder();
    encoding.writeVarUint(enc, 0); // feature flag
    for (let i = 0; i < 9; i++) {
      encoding.writeVarUint8Array(enc, new Uint8Array([0]));
    }
    encoding.writeVarUint(enc, 1); // numOfStateUpdates = 1
    encoding.writeVarUint(enc, 0x7fffffff); // numberOfStructs bomb
    const v2Bomb = encoding.toUint8Array(enc);
    try {
      loadBlockNoteFromYjs(v2Bomb, { yjsEncodingVersion: 2 });
      expect.unreachable();
    } catch (err) {
      expect((err as YjsLoadError).code).toBe("YJS_STRUCT_LIMIT_EXCEEDED");
    }

    // 2nd client group exceeding maxYjsStructs (1st client has 1 struct, 2nd client has 20 structs)
    const encMulti = encoding.createEncoder();
    encoding.writeVarUint(encMulti, 0);
    for (let i = 0; i < 9; i++) {
      encoding.writeVarUint8Array(encMulti, new Uint8Array([0]));
    }
    encoding.writeVarUint(encMulti, 2); // 2 clients
    encoding.writeVarUint(encMulti, 1); // client 1: 1 GC struct
    encoding.writeVarUint(encMulti, 0); // client 1 clock
    encoding.writeVarUint(encMulti, 20); // client 2: 20 GC structs > limit 5
    encoding.writeVarUint(encMulti, 0); // client 2 clock
    const v2MultiBomb = encoding.toUint8Array(encMulti);
    try {
      loadBlockNoteFromYjs(v2MultiBomb, { yjsEncodingVersion: 2, maxYjsStructs: 5 });
      expect.unreachable();
    } catch (err) {
      expect((err as YjsLoadError).code).toBe("YJS_STRUCT_LIMIT_EXCEEDED");
    }
  });
});
