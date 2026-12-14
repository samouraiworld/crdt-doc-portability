/** Deterministic generator for corpus/v1 fixtures using real pinned @blocknote/core@0.22.0 + Yjs. */

import { createHash } from "node:crypto";
import { mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";

import { BlockNoteEditor, blockToNode } from "@blocknote/core";
import { prosemirrorToYXmlFragment } from "y-prosemirror";
import * as Y from "yjs";

import {
  convertYjsToInterchange,
  writeInterchangeBundle,
} from "../../../packages/converter/src/bundle_writer.js";
import type {
  AttachmentResolver,
  CommentThread,
} from "../../../packages/converter/src/types.js";

const FIXED_CLIENT_ID = 1001;
const CORPUS_ROOT = fileURLToPath(new URL("..", import.meta.url));

interface ScenarioDefinition {
  readonly slug: string;
  readonly documentId: string;
  readonly title: string;
  readonly blocks: readonly Record<string, unknown>[];
  readonly comments?: readonly CommentThread[];
  readonly attachmentResolver?: AttachmentResolver;
}

function encodeBlocksToYjs(editor: BlockNoteEditor, blocks: readonly Record<string, unknown>[]): Uint8Array {
  const pmSchema = editor.pmSchema;
  const blockContainerNodes = blocks.map((b) =>
    blockToNode(b as never, pmSchema, editor.schema.styleSchema),
  );
  const blockGroup = pmSchema.nodes["blockGroup"]!.create(null, blockContainerNodes);
  const pmDoc = pmSchema.nodes["doc"]!.create(null, [blockGroup]);

  const ydoc = new Y.Doc();
  ydoc.clientID = FIXED_CLIENT_ID;
  const fragment = ydoc.getXmlFragment("prosemirror");
  prosemirrorToYXmlFragment(pmDoc, fragment);
  return Y.encodeStateAsUpdate(ydoc);
}

const PNG_A = new Uint8Array([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x01, 0x41,
]);
const PNG_B = new Uint8Array([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x02, 0x42,
]);
const PDF_SPEC = new TextEncoder().encode("%PDF-1.7\n% Samourai Coop corpus attachment fixture\n");

function buildScenarios(): readonly ScenarioDefinition[] {
  const mediaMap: Record<string, { id: string; originalName: string; mediaType: string; bytes: Uint8Array }> = {
    "local://att-1/diagram.png": {
      id: "att-1",
      originalName: "diagram.png",
      mediaType: "image/png",
      bytes: PNG_A,
    },
    "local://att-2/diagram.png": {
      id: "att-2",
      originalName: "diagram.png",
      mediaType: "image/png",
      bytes: PNG_B,
    },
    "local://att-3/annex.pdf": {
      id: "att-3",
      originalName: "annex.pdf",
      mediaType: "application/pdf",
      bytes: PDF_SPEC,
    },
  };

  const adversarialMediaMap: Record<
    string,
    { id: string; originalName: string; mediaType: string; bytes: Uint8Array }
  > = {
    "../../etc/passwd.png": {
      id: "att-trav",
      originalName: "../../etc/passwd.png",
      mediaType: "image/png",
      bytes: PNG_A,
    },
  };

  return [
    {
      slug: "01-basic-structured",
      documentId: "corpus-v1-01",
      title: "Basic Structured Document",
      blocks: [
        {
          id: "blk-h1",
          type: "heading",
          props: { level: 1, textColor: "default", backgroundColor: "default", textAlignment: "left" },
          content: [{ type: "text", text: "Interoperability Specification", styles: {} }],
          children: [],
        },
        {
          id: "blk-p1",
          type: "paragraph",
          props: { textColor: "default", backgroundColor: "default", textAlignment: "left" },
          content: [
            { type: "text", text: "Contains ", styles: {} },
            { type: "text", text: "bold", styles: { bold: true } },
            { type: "text", text: ", ", styles: {} },
            { type: "text", text: "italic", styles: { italic: true } },
            { type: "text", text: ", ", styles: {} },
            { type: "text", text: "strike", styles: { strike: true } },
            { type: "text", text: ", ", styles: {} },
            { type: "text", text: "inline_code()", styles: { code: true } },
            { type: "text", text: ", and ", styles: {} },
            {
              type: "link",
              href: "https://workspacecommons.org/spec",
              content: [{ type: "text", text: "Workspace Commons", styles: {} }],
            },
            { type: "text", text: ".", styles: {} },
          ],
          children: [],
        },
        {
          id: "blk-b1",
          type: "bulletListItem",
          props: { textColor: "default", backgroundColor: "default", textAlignment: "left" },
          content: [{ type: "text", text: "First bullet item", styles: {} }],
          children: [
            {
              id: "blk-b1-1",
              type: "bulletListItem",
              props: { textColor: "default", backgroundColor: "default", textAlignment: "left" },
              content: [{ type: "text", text: "Nested bullet child", styles: {} }],
              children: [],
            },
          ],
        },
        {
          id: "blk-n1",
          type: "numberedListItem",
          props: { textColor: "default", backgroundColor: "default", textAlignment: "left" },
          content: [{ type: "text", text: "Step one", styles: {} }],
          children: [],
        },
        {
          id: "blk-c1",
          type: "checkListItem",
          props: { checked: true, textColor: "default", backgroundColor: "default", textAlignment: "left" },
          content: [{ type: "text", text: "Verify SHA-256 manifest", styles: {} }],
          children: [],
        },
        {
          id: "blk-code1",
          type: "codeBlock",
          props: { language: "typescript" },
          content: [{ type: "text", text: "const ok = true;\nconsole.log(`fence: ```${ok}````);", styles: {} }],
          children: [],
        },
      ],
    },
    {
      slug: "02-tables-and-layout",
      documentId: "corpus-v1-02",
      title: "Tables and Degraded Layout Attributes",
      blocks: [
        {
          id: "blk-t-h1",
          type: "heading",
          props: { level: 2, textColor: "blue", backgroundColor: "default", textAlignment: "center" },
          content: [{ type: "text", text: "Capability Matrix", styles: { underline: true } }],
          children: [],
        },
        {
          id: "blk-t1",
          type: "table",
          props: { textColor: "default" },
          content: {
            type: "tableContent",
            rows: [
              {
                cells: [
                  [{ type: "text", text: "Control", styles: { bold: true } }],
                  [{ type: "text", text: "Status | Notes", styles: { bold: true } }],
                ],
              },
              {
                cells: [
                  [{ type: "text", text: "Yjs Projection", styles: {} }],
                  [{ type: "text", text: "Lossless | Deterministic", styles: {} }],
                ],
              },
            ],
          },
          children: [],
        },
        {
          id: "blk-nested-parent",
          type: "paragraph",
          props: { textColor: "default", backgroundColor: "yellow", textAlignment: "left" },
          content: [{ type: "text", text: "Parent callout paragraph.", styles: {} }],
          children: [
            {
              id: "blk-nested-child",
              type: "paragraph",
              props: { textColor: "default", backgroundColor: "default", textAlignment: "left" },
              content: [{ type: "text", text: "Nested non-list child paragraph.", styles: {} }],
              children: [],
            },
          ],
        },
      ],
    },
    {
      slug: "03-attachments-and-media",
      documentId: "corpus-v1-03",
      title: "Attachments, Collisions, and Remote Media Privacy",
      attachmentResolver: (url: string) => mediaMap[url] ?? null,
      blocks: [
        {
          id: "blk-img1",
          type: "image",
          props: {
            url: "local://att-1/diagram.png",
            caption: "Architecture Diagram A",
            name: "diagram.png",
            previewWidth: 512,
          },
          content: undefined,
          children: [],
        },
        {
          id: "blk-img2",
          type: "image",
          props: {
            url: "local://att-2/diagram.png",
            caption: "Architecture Diagram B (same filename, distinct bytes)",
            name: "diagram.png",
          },
          content: undefined,
          children: [],
        },
        {
          id: "blk-file1",
          type: "file",
          props: {
            url: "local://att-3/annex.pdf",
            caption: "Compliance Annex",
            name: "annex.pdf",
          },
          content: undefined,
          children: [],
        },
        {
          id: "blk-remote-img",
          type: "image",
          props: {
            url: "https://tracker.invalid/pixel.png",
            caption: "Remote Tracking Pixel",
            name: "pixel.png",
          },
          content: undefined,
          children: [],
        },
      ],
    },
    {
      slug: "04-comments-and-annotations",
      documentId: "corpus-v1-04",
      title: "Comments, Pseudonymization, and Orphan Anchors",
      comments: [
        {
          thread_id: "thr-1",
          block_id: "blk-ann-1",
          utf16_start: 0,
          utf16_end: 26,
          resolved: false,
          messages: [
            {
              message_id: "msg-1",
              author_ref: "alice@example.org",
              created_at_utc: "2026-12-13T10:00:00Z",
              body: "Please verify RGAA contrast metadata.",
            },
          ],
        },
        {
          thread_id: "thr-orphan",
          block_id: "blk-deleted-999",
          utf16_start: 0,
          utf16_end: 10,
          resolved: true,
          messages: [
            {
              message_id: "msg-2",
              author_ref: "bob@example.org",
              created_at_utc: "2026-12-13T10:05:00Z",
              body: "Comment on deleted paragraph.",
            },
          ],
        },
      ],
      blocks: [
        {
          id: "blk-ann-1",
          type: "paragraph",
          props: { textColor: "default", backgroundColor: "default", textAlignment: "left" },
          content: [
            { type: "text", text: "Annotated policy statement with ", styles: {} },
            { type: "text", text: "highlighted warning", styles: { textColor: "red" } },
            { type: "text", text: ".", styles: {} },
          ],
          children: [],
        },
      ],
    },
    {
      slug: "05-unknown-and-adversarial",
      documentId: "corpus-v1-05",
      title: "Adversarial Inputs and Security Neutralization",
      attachmentResolver: (url: string) => adversarialMediaMap[url] ?? null,
      blocks: [
        {
          id: "blk-adv-links",
          type: "paragraph",
          props: { textColor: "default", backgroundColor: "default", textAlignment: "left" },
          content: [
            {
              type: "link",
              href: "javascript:alert(1)",
              content: [{ type: "text", text: "Click XSS", styles: {} }],
            },
            { type: "text", text: " | ", styles: {} },
            {
              type: "link",
              href: "data:text/html,<script>alert(1)</script>",
              content: [{ type: "text", text: "Data URI", styles: {} }],
            },
            { type: "text", text: " | ", styles: {} },
            {
              type: "text",
              text: "Trojan\u202ESource <script>evil()</script>",
              styles: {},
            },
          ],
          children: [],
        },
        {
          id: "blk-adv-trav",
          type: "image",
          props: {
            url: "../../etc/passwd.png",
            caption: "Traversal Attachment",
            name: "../../etc/passwd.png",
          },
          content: undefined,
          children: [],
        },
      ],
    },
  ];
}

function collectFilesSorted(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir).sort()) {
    if (entry === "generator" || entry === "CHECKSUMS.sha256") continue;
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      out.push(...collectFilesSorted(full));
    } else if (st.isFile()) {
      out.push(full);
    }
  }
  return out;
}

function main(): void {
  const editor = BlockNoteEditor.create({ _headless: true });
  const scenarios = buildScenarios();

  for (const scenario of scenarios) {
    const scenDir = join(CORPUS_ROOT, scenario.slug);
    rmSync(scenDir, { recursive: true, force: true });
    mkdirSync(scenDir, { recursive: true });

    const yjsBytes = encodeBlocksToYjs(editor, scenario.blocks);
    writeFileSync(join(scenDir, "input.yjs"), yjsBytes);

    if (scenario.comments) {
      writeFileSync(
        join(scenDir, "input.comments.json"),
        `${JSON.stringify({ threads: scenario.comments }, null, 2)}\n`,
      );
    }

    const result = convertYjsToInterchange(yjsBytes, {
      documentId: scenario.documentId,
      title: scenario.title,
      exportedAtUtc: null,
      ...(scenario.comments
        ? {
            comments: scenario.comments,
            pseudonymSalt: "wc-corpus-v1-deterministic-fixture-salt",
          }
        : {}),
      ...(scenario.attachmentResolver ? { attachmentResolver: scenario.attachmentResolver } : {}),
    });

    writeInterchangeBundle(join(scenDir, "expected.wcdoc"), result);
  }

  const allFiles = collectFilesSorted(CORPUS_ROOT);
  const checksumLines = allFiles.map((filePath) => {
    const bytes = readFileSync(filePath);
    const digest = createHash("sha256").update(bytes).digest("hex");
    const rel = relative(CORPUS_ROOT, filePath).replace(/\\/g, "/");
    return `${digest}  ${rel}`;
  });
  writeFileSync(join(CORPUS_ROOT, "CHECKSUMS.sha256"), `${checksumLines.join("\n")}\n`);
  console.log(`Generated ${scenarios.length} corpus fixtures (${checksumLines.length} checksummed files).`);
}

main();
