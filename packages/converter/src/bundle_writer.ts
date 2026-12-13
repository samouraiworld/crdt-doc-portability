/** Deterministic bundle assembly, atomic staged directory writer, and integrity verifier. */

import { createHash, createHmac, randomBytes } from "node:crypto";
import {
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { basename, dirname, join, resolve } from "node:path";

import { LossTracker } from "./loss_tracker.js";
import { ALLOWED_ATTACHMENT_EXTS, emitMarkdownFromBlocks } from "./markdown_emitter.js";
import type {
  AnchorsDocument,
  CommentsDocument,
  CommentThread,
  ConversionResult,
  ExportOptions,
  FileDigest,
  InterchangeManifest,
} from "./types.js";
import { loadBlockNoteFromYjs, PINNED_BLOCKNOTE_VERSION } from "./yjs_loader.js";

const REQUIRED_MANIFEST_FILES = [
  "anchors.json",
  "comments.json",
  "document.md",
  "loss-report.json",
] as const;

const ATTACHMENT_REL_RE = /^attachments\/([0-9a-f]{64})\.([a-z0-9]{1,8})$/;

function sha256OfBytes(buf: Uint8Array): FileDigest {
  return {
    sha256: createHash("sha256").update(buf).digest("hex"),
    byte_length: buf.byteLength,
  };
}

function sha256OfString(text: string): FileDigest {
  return sha256OfBytes(Buffer.from(text, "utf-8"));
}

function stableJson(value: unknown): string {
  return `${JSON.stringify(value, null, 2)}\n`;
}

function pseudonymizeAuthor(salt: string, rawAuthor: string): string {
  const digest = createHmac("sha256", salt).update(`author:${rawAuthor}`).digest("hex");
  return `usr_${digest.slice(0, 16)}`;
}

function validateAttachmentRelPath(relPath: string): { shaFromPath: string; ext: string } {
  const match = ATTACHMENT_REL_RE.exec(relPath);
  if (!match) {
    throw new Error(`Refused non-content-addressed attachment path: ${relPath}`);
  }
  const shaFromPath = match[1]!;
  const ext = match[2]!;
  if (!ALLOWED_ATTACHMENT_EXTS.has(ext)) {
    throw new Error(`Refused disallowed attachment extension ".${ext}": ${relPath}`);
  }
  return { shaFromPath, ext };
}

/** Convert raw Yjs update bytes into a deterministic wc.doc.interchange.v0.1 result in memory. */
export function convertYjsToInterchange(
  updateBytes: Uint8Array,
  options: ExportOptions,
): ConversionResult {
  const loaded = loadBlockNoteFromYjs(updateBytes, {
    ...(options.fragmentName !== undefined ? { fragmentName: options.fragmentName } : {}),
    ...(options.yjsEncodingVersion !== undefined
      ? { yjsEncodingVersion: options.yjsEncodingVersion }
      : {}),
    ...(options.maxInputBytes !== undefined ? { maxInputBytes: options.maxInputBytes } : {}),
    ...(options.maxYjsStructs !== undefined ? { maxYjsStructs: options.maxYjsStructs } : {}),
  });

  const tracker = new LossTracker();
  const emitted = emitMarkdownFromBlocks(loaded.blocks, {
    tracker,
    maxBlockDepth: options.maxBlockDepth ?? 32,
    ...(options.attachmentResolver !== undefined
      ? { attachmentResolver: options.attachmentResolver }
      : {}),
  });

  const knownBlockIds = new Set(emitted.anchors.map((a) => a.block_id));
  const pseudonymize = options.pseudonymizeComments ?? true;
  const salt = options.pseudonymSalt ?? "wc-doc-default-pseudonym-salt";

  const processedThreads: CommentThread[] = [];
  for (const thread of options.comments ?? []) {
    const validOffsets =
      Number.isInteger(thread.utf16_start) &&
      Number.isInteger(thread.utf16_end) &&
      thread.utf16_start >= 0 &&
      thread.utf16_end >= thread.utf16_start;

    if (!knownBlockIds.has(thread.block_id) || !validOffsets) {
      tracker.recordOrphanAnchor(thread.block_id, thread.thread_id);
      continue;
    }
    tracker.recordPreservedThread();
    // Reconstruct strictly from allowlisted schema fields so extra private fields never leak.
    processedThreads.push({
      thread_id: String(thread.thread_id),
      block_id: String(thread.block_id),
      utf16_start: thread.utf16_start,
      utf16_end: thread.utf16_end,
      resolved: Boolean(thread.resolved),
      messages: thread.messages.map((m) => ({
        message_id: String(m.message_id),
        author_ref: pseudonymize
          ? pseudonymizeAuthor(salt, String(m.author_ref))
          : String(m.author_ref),
        created_at_utc: String(m.created_at_utc),
        body: String(m.body),
      })),
    });
  }

  const anchors: AnchorsDocument = {
    schema: "wc.doc.anchors.v0.1",
    anchors: emitted.anchors,
  };
  const comments: CommentsDocument = {
    schema: "wc.doc.comments.v0.1",
    pseudonymized: pseudonymize,
    threads: processedThreads,
  };
  const lossReport = tracker.buildReport();

  const anchorsJson = stableJson(anchors);
  const commentsJson = stableJson(comments);
  const lossJson = stableJson(lossReport);

  const manifest: InterchangeManifest = {
    schema: "wc.doc.interchange.v0.1",
    source_editor: "blocknote",
    source_schema_version: PINNED_BLOCKNOTE_VERSION,
    crdt_engine: "yjs",
    fragment_name: loaded.fragmentName,
    yjs_encoding_version: loaded.yjsEncodingVersion,
    source_state_sha256: createHash("sha256").update(updateBytes).digest("hex"),
    document_id: options.documentId,
    title: options.title,
    exported_at_utc: options.exportedAtUtc ?? null,
    files: {
      "document.md": sha256OfString(emitted.markdown),
      "anchors.json": sha256OfString(anchorsJson),
      "comments.json": sha256OfString(commentsJson),
      "loss-report.json": sha256OfString(lossJson),
    },
    attachments: emitted.attachments,
  };

  return {
    manifest,
    markdown: emitted.markdown,
    anchors,
    comments,
    lossReport,
    attachmentBlobs: emitted.attachmentBlobs,
  };
}

/** Atomically stage bundle in a private sibling directory and publish without overwriting target. */
export function writeInterchangeBundle(targetDir: string, result: ConversionResult): void {
  const absTarget = resolve(targetDir);
  if (existsSync(absTarget)) {
    throw new Error(`Refused to overwrite existing bundle target: ${absTarget}`);
  }

  const parentDir = dirname(absTarget);
  const stageDir = join(
    parentDir,
    `.${basename(absTarget)}.staging-${randomBytes(8).toString("hex")}`,
  );
  mkdirSync(stageDir, { recursive: false, mode: 0o700 });

  try {
    writeFileSync(join(stageDir, "manifest.json"), stableJson(result.manifest), { flag: "wx" });
    writeFileSync(join(stageDir, "document.md"), result.markdown, { flag: "wx" });
    writeFileSync(join(stageDir, "anchors.json"), stableJson(result.anchors), { flag: "wx" });
    writeFileSync(join(stageDir, "comments.json"), stableJson(result.comments), { flag: "wx" });
    writeFileSync(join(stageDir, "loss-report.json"), stableJson(result.lossReport), {
      flag: "wx",
    });

    if (result.attachmentBlobs.size > 0) {
      const attDir = join(stageDir, "attachments");
      mkdirSync(attDir, { recursive: false, mode: 0o700 });
      for (const [relPath, bytes] of result.attachmentBlobs.entries()) {
        const { shaFromPath } = validateAttachmentRelPath(relPath);
        const actualSha = createHash("sha256").update(bytes).digest("hex");
        if (actualSha !== shaFromPath) {
          throw new Error(
            `Attachment blob digest mismatch at write time: path=${shaFromPath}, bytes=${actualSha}`,
          );
        }
        const full = resolve(stageDir, relPath);
        if (!full.startsWith(`${attDir}/`)) {
          throw new Error(`Attachment path escaped stage directory: ${relPath}`);
        }
        writeFileSync(full, bytes, { flag: "wx" });
      }
    }

    // Re-check right before atomic rename (prevents replacing an existing bundle).
    if (existsSync(absTarget)) {
      throw new Error(`Target bundle path appeared during staging: ${absTarget}`);
    }
    renameSync(stageDir, absTarget);
  } catch (err) {
    rmSync(stageDir, { recursive: true, force: true });
    throw err;
  }
}

/** Verify an on-disk .wcdoc bundle: rejects symlinks, arbitrary keys, path escapes, and hash mismatches. */
export function verifyInterchangeBundle(bundleDir: string): InterchangeManifest {
  const absDir = resolve(bundleDir);
  const rootStat = lstatSync(absDir);
  if (!rootStat.isDirectory() || rootStat.isSymbolicLink()) {
    throw new Error(`Bundle root is not a real non-symlink directory: ${absDir}`);
  }

  const manifestPath = join(absDir, "manifest.json");
  const manifestStat = lstatSync(manifestPath);
  if (!manifestStat.isFile() || manifestStat.isSymbolicLink()) {
    throw new Error("manifest.json must be a regular non-symlink file.");
  }

  const manifestRaw = readFileSync(manifestPath, "utf-8");
  const manifest = JSON.parse(manifestRaw) as InterchangeManifest;

  if (manifest.schema !== "wc.doc.interchange.v0.1") {
    throw new Error(`Unsupported manifest schema: ${String(manifest.schema)}`);
  }

  // Enforce exact closed inventory of manifest.files (never trust arbitrary user keys as paths).
  const declaredKeys = Object.keys(manifest.files ?? {}).sort();
  if (
    declaredKeys.length !== REQUIRED_MANIFEST_FILES.length ||
    !REQUIRED_MANIFEST_FILES.every((k, i) => declaredKeys[i] === k)
  ) {
    throw new Error(
      `Manifest files inventory mismatch: expected [${REQUIRED_MANIFEST_FILES.join(", ")}], got [${declaredKeys.join(", ")}]`,
    );
  }

  for (const name of REQUIRED_MANIFEST_FILES) {
    const expected = manifest.files[name]!;
    const filePath = join(absDir, name);
    const st = lstatSync(filePath);
    if (!st.isFile() || st.isSymbolicLink()) {
      throw new Error(`Bundle entry is not a regular non-symlink file: ${name}`);
    }
    const bytes = readFileSync(filePath);
    const actual = sha256OfBytes(bytes);
    if (actual.sha256 !== expected.sha256 || actual.byte_length !== expected.byte_length) {
      throw new Error(`Digest mismatch for ${name}: expected ${expected.sha256}, got ${actual.sha256}`);
    }
  }

  if (!Array.isArray(manifest.attachments)) {
    throw new Error("Manifest attachments must be an array.");
  }

  if (manifest.attachments.length > 0) {
    const attDirPath = join(absDir, "attachments");
    const attDirStat = lstatSync(attDirPath);
    if (!attDirStat.isDirectory() || attDirStat.isSymbolicLink()) {
      throw new Error("Bundle attachments/ directory must be a non-symlink directory.");
    }
  }

  for (const att of manifest.attachments) {
    const { shaFromPath } = validateAttachmentRelPath(att.relative_path);
    if (shaFromPath !== att.sha256) {
      throw new Error(
        `Attachment filename hash (${shaFromPath}) does not match declared sha256 (${att.sha256}).`,
      );
    }
    const full = resolve(absDir, att.relative_path);
    if (!full.startsWith(`${absDir}/attachments/`)) {
      throw new Error(`Attachment path traversal blocked: ${att.relative_path}`);
    }
    const ast = lstatSync(full);
    if (!ast.isFile() || ast.isSymbolicLink()) {
      throw new Error(`Attachment is not a regular non-symlink file: ${att.relative_path}`);
    }
    const bytes = readFileSync(full);
    const actual = sha256OfBytes(bytes);
    if (actual.sha256 !== att.sha256 || actual.byte_length !== att.byte_length) {
      throw new Error(`Attachment digest mismatch for ${att.relative_path}`);
    }
  }

  return manifest;
}
