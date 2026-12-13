import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import Ajv2020 from "ajv/dist/2020.js";
import remarkGfm from "remark-gfm";
import remarkParse from "remark-parse";
import { unified } from "unified";
import { describe, expect, it } from "vitest";

import { verifyInterchangeBundle } from "../packages/converter/src/bundle_writer.js";

const CORPUS_ROOT = resolve("corpus/v1");
const SCHEMAS_ROOT = resolve("schemas");
const SCENARIOS = [
  "01-basic-structured",
  "02-tables-and-layout",
  "03-attachments-and-media",
  "04-comments-and-annotations",
  "05-unknown-and-adversarial",
] as const;

function walkMdast(node: unknown, visit: (n: Record<string, unknown>) => void): void {
  if (!node || typeof node !== "object") return;
  const rec = node as Record<string, unknown>;
  visit(rec);
  if (Array.isArray(rec["children"])) {
    for (const child of rec["children"]) {
      walkMdast(child, visit);
    }
  }
}

describe("corpus v1 integrity, schemas, GFM AST, and two-process determinism", () => {
  const ajv = new Ajv2020({ allErrors: true, strict: false });
  const validateManifest = ajv.compile(
    JSON.parse(readFileSync(join(SCHEMAS_ROOT, "manifest.schema.json"), "utf-8")),
  );
  const validateLoss = ajv.compile(
    JSON.parse(readFileSync(join(SCHEMAS_ROOT, "loss-report.schema.json"), "utf-8")),
  );
  const validateComments = ajv.compile(
    JSON.parse(readFileSync(join(SCHEMAS_ROOT, "comments.schema.json"), "utf-8")),
  );
  const validateAnchors = ajv.compile(
    JSON.parse(readFileSync(join(SCHEMAS_ROOT, "anchors.schema.json"), "utf-8")),
  );

  it("matches every SHA-256 digest in corpus/v1/CHECKSUMS.sha256", () => {
    const lines = readFileSync(join(CORPUS_ROOT, "CHECKSUMS.sha256"), "utf-8")
      .trim()
      .split("\n");
    expect(lines.length).toBeGreaterThanOrEqual(30);
    for (const line of lines) {
      const [expectedSha, relPath] = line.split("  ");
      expect(expectedSha).toMatch(/^[0-9a-f]{64}$/);
      expect(relPath).toBeTruthy();
      const bytes = readFileSync(join(CORPUS_ROOT, relPath!));
      const actualSha = createHash("sha256").update(bytes).digest("hex");
      expect(actualSha).toBe(expectedSha);
    }
  });

  for (const slug of SCENARIOS) {
    it(`validates ${slug} bundle integrity, all 4 JSON schemas, and remark GFM AST`, () => {
      const bundleDir = join(CORPUS_ROOT, slug, "expected.wcdoc");
      const manifest = verifyInterchangeBundle(bundleDir);

      expect(validateManifest(manifest), JSON.stringify(validateManifest.errors)).toBe(true);
      const loss = JSON.parse(readFileSync(join(bundleDir, "loss-report.json"), "utf-8"));
      expect(validateLoss(loss), JSON.stringify(validateLoss.errors)).toBe(true);
      const comments = JSON.parse(readFileSync(join(bundleDir, "comments.json"), "utf-8"));
      expect(validateComments(comments), JSON.stringify(validateComments.errors)).toBe(true);
      const anchors = JSON.parse(readFileSync(join(bundleDir, "anchors.json"), "utf-8"));
      expect(validateAnchors(anchors), JSON.stringify(validateAnchors.errors)).toBe(true);

      // Independent CommonMark + GFM AST parse verification
      const md = readFileSync(join(bundleDir, "document.md"), "utf-8");
      const mdLines = md.trimEnd().split("\n");
      for (const anchor of anchors.anchors as Array<{
        block_id: string;
        markdown_line_start: number;
        markdown_line_end: number;
      }>) {
        expect(anchor.markdown_line_start).toBeGreaterThanOrEqual(1);
        expect(anchor.markdown_line_end).toBeGreaterThanOrEqual(anchor.markdown_line_start);
        expect(anchor.markdown_line_end).toBeLessThanOrEqual(mdLines.length);
      }
      const tree = unified().use(remarkParse).use(remarkGfm).parse(md);
      const nodeTypes = new Set<string>();
      walkMdast(tree, (n) => {
        if (typeof n["type"] === "string") nodeTypes.add(n["type"]);
        // Zero raw HTML injection nodes anywhere in exported Markdown
        expect(n["type"]).not.toBe("html");
        // Zero unsafe link schemes or remote images in emitted AST
        if (n["type"] === "link" && typeof n["url"] === "string") {
          expect(n["url"].toLowerCase()).not.toMatch(/^(javascript|data|vbscript):/);
        }
        if (n["type"] === "image" && typeof n["url"] === "string") {
          expect(n["url"]).toMatch(/^attachments\/[0-9a-f]{64}\.[a-z0-9]{1,8}$/);
        }
      });

      if (slug === "01-basic-structured") {
        expect(nodeTypes.has("heading")).toBe(true);
        expect(nodeTypes.has("list")).toBe(true);
        expect(nodeTypes.has("code")).toBe(true);
        expect(nodeTypes.has("link")).toBe(true);
      }
      if (slug === "02-tables-and-layout") {
        expect(nodeTypes.has("table")).toBe(true);
      }
      if (slug === "03-attachments-and-media") {
        expect(manifest.attachments.length).toBe(3);
        const paths = new Set(manifest.attachments.map((a) => a.relative_path));
        expect(paths.size).toBe(3);
      }
      if (slug === "04-comments-and-annotations") {
        expect(comments.pseudonymized).toBe(true);
        expect(comments.threads.length).toBe(1);
        expect(comments.threads[0].messages[0].author_ref).toMatch(/^usr_[0-9a-f]{16}$/);
        expect(loss.sidecar_summary.orphan_anchors).toBe(1);
      }
    });
  }

  it("produces byte-for-byte identical outputs across two independent Node processes", () => {
    const tmp = mkdtempSync(join(tmpdir(), "wcdoc-det-"));
    try {
      const inYjs = join(CORPUS_ROOT, "01-basic-structured", "input.yjs");
      const outA = join(tmp, "run-a.wcdoc");
      const outB = join(tmp, "run-b.wcdoc");
      const cli = resolve("packages/converter/src/cli.ts");
      const tsxBin = resolve("node_modules/.bin/tsx");

      execFileSync(tsxBin, [cli, "export", "--in", inYjs, "--out", outA, "--doc-id", "det-1", "--title", "Det"]);
      execFileSync(tsxBin, [cli, "export", "--in", inYjs, "--out", outB, "--doc-id", "det-1", "--title", "Det"]);

      for (const fname of ["manifest.json", "document.md", "anchors.json", "comments.json", "loss-report.json"]) {
        const a = readFileSync(join(outA, fname));
        const b = readFileSync(join(outB, fname));
        expect(Buffer.compare(a, b), `Mismatch in ${fname}`).toBe(0);
      }

      const verifyOut = execFileSync(tsxBin, [cli, "verify", "--bundle", outA], { encoding: "utf-8" });
      expect(JSON.parse(verifyOut).status).toBe("verified");
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});
