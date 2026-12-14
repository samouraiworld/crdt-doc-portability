#!/usr/bin/env node
/** CLI for exporting and verifying wc.doc.interchange.v0.1 bundles from BlockNote/Yjs state. */

import { closeSync, openSync, readSync } from "node:fs";
import { basename } from "node:path";

import {
  convertYjsToInterchange,
  verifyInterchangeBundle,
  writeInterchangeBundle,
} from "./bundle_writer.js";
import {
  exportYjsToNextGraphBridge,
  importNextGraphBridgeToInterchange,
  readNextGraphBridgeBundle,
  writeNextGraphBridgeBundle,
} from "./nextgraph_bridge.js";
import type { CommentThread } from "./types.js";
import { DEFAULT_MAX_INPUT_BYTES, YjsLoadError } from "./yjs_loader.js";

function usage(): never {
  console.error(
    [
      "Usage:",
      "  crdt-doc-portability export --in <state.yjs> --out <bundle.wcdoc> [--title <title>] [--doc-id <id>] [--fragment <name>] [--yjs-encoding-version <1|2>] [--comments <comments.json>] [--exported-at <iso8601>]",
      "  crdt-doc-portability verify --bundle <bundle.wcdoc>",
      "  crdt-doc-portability export-nextgraph --in <state.yjs> --out <envelope.ngdoc> [--title <title>] [--doc-id <id>] [--fragment <name>] [--yjs-encoding-version <1|2>] [--comments <comments.json>] [--exported-at <iso8601>]",
      "  crdt-doc-portability import-nextgraph --in <envelope.ngdoc> --out <bundle.wcdoc>",
    ].join("\n"),
  );
  process.exit(2);
}

function parseStrictFlags(
  args: readonly string[],
  allowed: ReadonlySet<string>,
): Map<string, string> {
  const out = new Map<string, string>();
  for (let i = 0; i < args.length; i += 2) {
    const flag = args[i]!;
    if (!allowed.has(flag) || i + 1 >= args.length) {
      console.error(`Unknown or incomplete flag: ${flag}`);
      usage();
    }
    out.set(flag, args[i + 1]!);
  }
  return out;
}

/** Read a file with a strict upper bound to reject oversized inputs before full allocation. */
function readFileBounded(path: string, maxBytes: number): Uint8Array {
  const fd = openSync(path, "r");
  try {
    const chunks: Buffer[] = [];
    let total = 0;
    const chunkSize = 64 * 1024;
    while (true) {
      const buf = Buffer.allocUnsafe(Math.min(chunkSize, maxBytes + 1 - total));
      const n = readSync(fd, buf, 0, buf.length, null);
      if (n === 0) break;
      total += n;
      if (total > maxBytes) {
        throw new YjsLoadError(
          "INPUT_SIZE_EXCEEDED",
          `Input file "${path}" exceeds hard limit of ${maxBytes} bytes.`,
        );
      }
      chunks.push(buf.subarray(0, n));
    }
    return Buffer.concat(chunks, total);
  } finally {
    closeSync(fd);
  }
}

const RFC3339_UTC_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;

function validateExportedAt(raw: string | undefined): string | null {
  if (raw === undefined) return null;
  const ms = Date.parse(raw);
  if (
    !RFC3339_UTC_RE.test(raw) ||
    Number.isNaN(ms) ||
    new Date(ms).toISOString() !== `${raw.slice(0, -1)}.000Z`
  ) {
    console.error(
      `Invalid --exported-at timestamp (expected YYYY-MM-DDTHH:MM:SSZ): ${JSON.stringify(raw)}`,
    );
    process.exit(2);
  }
  return raw;
}

function loadValidatedComments(commentsPath: string): readonly CommentThread[] {
  const commentsText = Buffer.from(
    readFileBounded(commentsPath, DEFAULT_MAX_INPUT_BYTES),
  ).toString("utf-8");
  const parsed = JSON.parse(commentsText) as { readonly threads?: unknown };
  if (!parsed || typeof parsed !== "object" || !Array.isArray(parsed.threads)) {
    console.error("Invalid --comments JSON: expected an object with an array 'threads' field.");
    process.exit(2);
  }
  return parsed.threads as readonly CommentThread[];
}

function readOptionalSalt(saltFile: string | undefined): string | undefined {
  if (!saltFile) return undefined;
  return Buffer.from(readFileBounded(saltFile, 4096)).toString("utf-8").trim();
}

function main(argv: readonly string[]): void {
  const cmd = argv[0];
  if (cmd === "export") {
    const flags = parseStrictFlags(
      argv.slice(1),
      new Set([
        "--in",
        "--out",
        "--title",
        "--doc-id",
        "--fragment",
        "--yjs-encoding-version",
        "--comments",
        "--exported-at",
        "--pseudonym-salt-file",
      ]),
    );
    const inPath = flags.get("--in");
    const outPath = flags.get("--out");
    if (!inPath || !outPath) usage();

    const rawEncVer = flags.get("--yjs-encoding-version");
    let yjsEncodingVersion: 1 | 2 = 1;
    if (rawEncVer !== undefined) {
      if (rawEncVer === "1") yjsEncodingVersion = 1;
      else if (rawEncVer === "2") yjsEncodingVersion = 2;
      else {
        console.error(`Invalid --yjs-encoding-version: ${rawEncVer} (expected 1 or 2).`);
        process.exit(2);
      }
    }

    const title = flags.get("--title") ?? basename(inPath, ".yjs");
    const documentId = flags.get("--doc-id") ?? title;
    const fragmentName = flags.get("--fragment") ?? "prosemirror";
    const exportedAtUtc = validateExportedAt(flags.get("--exported-at"));
    const commentsPath = flags.get("--comments");
    const pseudonymSalt = readOptionalSalt(flags.get("--pseudonym-salt-file"));

    const comments: readonly CommentThread[] = commentsPath ? loadValidatedComments(commentsPath) : [];

    const bytes = readFileBounded(inPath, DEFAULT_MAX_INPUT_BYTES);
    const result = convertYjsToInterchange(bytes, {
      documentId,
      title,
      fragmentName,
      yjsEncodingVersion,
      exportedAtUtc,
      comments,
      ...(pseudonymSalt !== undefined ? { pseudonymSalt } : {}),
    });
    writeInterchangeBundle(outPath, result);
    console.log(
      JSON.stringify({
        status: "exported",
        out: outPath,
        blocks: result.lossReport.summary.total_blocks,
        loss_events: result.lossReport.events.length,
        source_state_sha256: result.manifest.source_state_sha256,
      }),
    );
    return;
  }

  if (cmd === "verify") {
    const flags = parseStrictFlags(argv.slice(1), new Set(["--bundle"]));
    const bundlePath = flags.get("--bundle");
    if (!bundlePath) usage();
    const manifest = verifyInterchangeBundle(bundlePath);
    console.log(
      JSON.stringify({
        status: "verified",
        schema: manifest.schema,
        document_id: manifest.document_id,
        attachments: manifest.attachments.length,
      }),
    );
    return;
  }

  if (cmd === "export-nextgraph") {
    const flags = parseStrictFlags(
      argv.slice(1),
      new Set([
        "--in",
        "--out",
        "--title",
        "--doc-id",
        "--fragment",
        "--yjs-encoding-version",
        "--comments",
        "--exported-at",
        "--pseudonym-salt-file",
      ]),
    );
    const inPath = flags.get("--in");
    const outPath = flags.get("--out");
    if (!inPath || !outPath) usage();

    const rawEncVer = flags.get("--yjs-encoding-version");
    let yjsEncodingVersion: 1 | 2 = 1;
    if (rawEncVer !== undefined) {
      if (rawEncVer === "1") yjsEncodingVersion = 1;
      else if (rawEncVer === "2") yjsEncodingVersion = 2;
      else {
        console.error(`Invalid --yjs-encoding-version: ${rawEncVer} (expected 1 or 2).`);
        process.exit(2);
      }
    }

    const title = flags.get("--title") ?? basename(inPath, ".yjs");
    const documentId = flags.get("--doc-id") ?? title;
    const fragmentName = flags.get("--fragment") ?? "prosemirror";
    const exportedAtUtc = validateExportedAt(flags.get("--exported-at"));
    const commentsPath = flags.get("--comments");
    const pseudonymSalt = readOptionalSalt(flags.get("--pseudonym-salt-file"));

    const comments: readonly CommentThread[] = commentsPath ? loadValidatedComments(commentsPath) : [];

    const bytes = readFileBounded(inPath, DEFAULT_MAX_INPUT_BYTES);
    const bridge = exportYjsToNextGraphBridge(bytes, {
      documentId,
      title,
      fragmentName,
      yjsEncodingVersion,
      exportedAtUtc,
      comments,
      ...(pseudonymSalt !== undefined ? { pseudonymSalt } : {}),
    });
    writeNextGraphBridgeBundle(outPath, bridge);
    console.log(
      JSON.stringify({
        status: "exported-nextgraph",
        out: outPath,
        document_iri: bridge.envelope.document_iri,
        rdf_triples: bridge.envelope.rdf.triple_count,
        state_sha256: bridge.envelope.crdt.state_sha256,
      }),
    );
    return;
  }

  if (cmd === "import-nextgraph") {
    const flags = parseStrictFlags(argv.slice(1), new Set(["--in", "--out"]));
    const inPath = flags.get("--in");
    const outPath = flags.get("--out");
    if (!inPath || !outPath) usage();

    const bridge = readNextGraphBridgeBundle(inPath);
    const imported = importNextGraphBridgeToInterchange(bridge, DEFAULT_MAX_INPUT_BYTES);
    writeInterchangeBundle(outPath, imported.conversion);
    console.log(
      JSON.stringify({
        status: "imported-nextgraph",
        out: outPath,
        document_iri: bridge.envelope.document_iri,
        source_state_sha256: imported.conversion.manifest.source_state_sha256,
      }),
    );
    return;
  }

  usage();
}

main(process.argv.slice(2));
