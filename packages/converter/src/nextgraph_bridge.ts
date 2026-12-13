/**
 * Reversible local-first CRDT + RDF N-Triples bridge between Workspace Commons
 * wc.doc.interchange.v0.1 bundles and NextGraph-compatible semantic envelopes.
 *
 * Design invariants:
 * - Zero network I/O; deterministic output byte-for-byte for identical inputs.
 * - Preserves exact Yjs CRDT binary state for lossless local-first mounting.
 * - Emits W3C RDF 1.1 N-Triples with strict literal escaping and content-addressed
 *   URNs (never interpolating untrusted strings into IRI angle brackets).
 * - Verifies cryptographic SHA-256 parity across Yjs state, RDF graph, attachments,
 *   and reconstructed interchange artifacts on round-trip import.
 */

import { createHash, randomBytes } from "node:crypto";
import {
  closeSync,
  constants as fsConstants,
  existsSync,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { basename, dirname, join, resolve } from "node:path";

import { convertYjsToInterchange } from "./bundle_writer.js";
import type {
  AttachmentManifestEntry,
  CommentsDocument,
  ConversionResult,
  ExportOptions,
  InterchangeManifest,
  LossReport,
  ResolvedAttachment,
} from "./types.js";
import { DEFAULT_MAX_INPUT_BYTES } from "./yjs_loader.js";

const RDF_TYPE = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";
const XSD_INTEGER = "http://www.w3.org/2001/XMLSchema#integer";
const XSD_BOOLEAN = "http://www.w3.org/2001/XMLSchema#boolean";
const XSD_DATETIME = "http://www.w3.org/2001/XMLSchema#dateTime";
const DCTERMS = "http://purl.org/dc/terms/";
const WCDOC = "https://workspacecommons.org/ns/wcdoc/v0.1#";

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const STRICT_BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const SAFE_IRI_RE = /^[A-Za-z][A-Za-z0-9+.-]*:[^\s<>"{}|\\^`]+$/;
const ATTACHMENT_REL_RE = /^attachments\/([0-9a-f]{64})\.([a-z0-9]{1,8})$/;
const MAX_EMBEDDED_ATTACHMENTS = 256;
const DEFAULT_MAX_TOTAL_ATTACHMENT_BYTES = 64 * 1024 * 1024;
const DEFAULT_MAX_ENVELOPE_BYTES = 96 * 1024 * 1024;

export interface NextGraphEmbeddedAttachment extends AttachmentManifestEntry {
  readonly content_base64: string;
}

export interface NextGraphEnvelope {
  readonly schema: "wc.nextgraph.bridge.v0.1";
  readonly document_iri: string;
  readonly interchange_schema: "wc.doc.interchange.v0.1";
  readonly document_id: string;
  readonly title: string;
  readonly exported_at_utc: string | null;
  readonly crdt: {
    readonly engine: "yjs";
    readonly fragment_name: string;
    readonly yjs_encoding_version: 1 | 2;
    readonly state_sha256: string;
    readonly byte_length: number;
    readonly state_base64: string;
  };
  readonly rdf: {
    readonly format: "application/n-triples";
    readonly file: "graph.nt";
    readonly triple_count: number;
    readonly sha256: string;
    readonly byte_length: number;
  };
  readonly interchange_manifest: InterchangeManifest;
  readonly comments: CommentsDocument;
  readonly loss_report: LossReport;
  readonly attachments: readonly NextGraphEmbeddedAttachment[];
}

export interface NextGraphBridgeBundle {
  readonly envelope: NextGraphEnvelope;
  readonly ntriples: string;
}

function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function stableJson(value: unknown): string {
  return `${JSON.stringify(value, null, 2)}\n`;
}

/** Validate and format an IRI token for W3C N-Triples 1.1. */
function ntIri(iri: string): string {
  if (!SAFE_IRI_RE.test(iri)) {
    throw new Error(`Refused unsafe RDF IRI: ${iri}`);
  }
  return `<${iri}>`;
}

/**
 * Strictly escape a string literal for W3C N-Triples 1.1.
 * Escapes control characters, quotes, backslashes, and Unicode bidi overrides.
 */
function ntLiteral(raw: string, datatypeIri?: string): string {
  let out = '"';
  for (let i = 0; i < raw.length; i++) {
    const code = raw.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < raw.length ? raw.charCodeAt(i + 1) : 0;
      if (next < 0xdc00 || next > 0xdfff) {
        throw new Error("Refused ill-formed Unicode lone high surrogate in RDF literal.");
      }
      const cp = ((code - 0xd800) << 10) + (next - 0xdc00) + 0x10000;
      if (cp >= 0xe0000 && cp <= 0xe007f) {
        out += `\\U${cp.toString(16).toUpperCase().padStart(8, "0")}`;
      } else {
        out += raw[i]! + raw[i + 1]!;
      }
      i++;
      continue;
    }
    if (code >= 0xdc00 && code <= 0xdfff) {
      throw new Error("Refused ill-formed Unicode lone low surrogate in RDF literal.");
    }
    if (code === 0x5c) {
      out += "\\\\";
    } else if (code === 0x22) {
      out += '\\"';
    } else if (code === 0x0a) {
      out += "\\n";
    } else if (code === 0x0d) {
      out += "\\r";
    } else if (code === 0x09) {
      out += "\\t";
    } else if (
      code <= 0x1f ||
      code === 0x7f ||
      code === 0x00ad ||
      code === 0x034f ||
      code === 0x061c ||
      code === 0x180e ||
      (code >= 0x200b && code <= 0x200f) ||
      (code >= 0x202a && code <= 0x202e) ||
      (code >= 0x2060 && code <= 0x2069) ||
      code === 0xfeff ||
      (code >= 0xfff9 && code <= 0xfffb)
    ) {
      out += `\\u${code.toString(16).toUpperCase().padStart(4, "0")}`;
    } else {
      out += raw[i]!;
    }
  }
  out += '"';
  if (datatypeIri !== undefined) {
    out += `^^${ntIri(datatypeIri)}`;
  }
  return out;
}

function ntTriple(subjectIri: string, predicateIri: string, objectToken: string): string {
  return `${ntIri(subjectIri)} ${ntIri(predicateIri)} ${objectToken} .`;
}

function decodeStrictBase64(encoded: string, maxBytes: number, label: string): Uint8Array {
  if (!STRICT_BASE64_RE.test(encoded)) {
    throw new Error(`Invalid canonical base64 payload for ${label}.`);
  }
  const estimated = Math.floor((encoded.length * 3) / 4);
  if (estimated > maxBytes + 2) {
    throw new Error(`Base64 payload for ${label} exceeds hard limit of ${maxBytes} bytes.`);
  }
  const decoded = Buffer.from(encoded, "base64");
  if (decoded.byteLength > maxBytes) {
    throw new Error(`Decoded payload for ${label} exceeds hard limit of ${maxBytes} bytes.`);
  }
  return decoded;
}

/** Emit canonical, lexicographically sorted W3C RDF 1.1 N-Triples for a conversion result. */
export function emitNextGraphNTriples(result: ConversionResult): {
  readonly documentIri: string;
  readonly ntriples: string;
  readonly tripleCount: number;
} {
  const { manifest, anchors, comments, lossReport } = result;
  if (!SHA256_HEX_RE.test(manifest.source_state_sha256)) {
    throw new Error(`Invalid source_state_sha256: ${manifest.source_state_sha256}`);
  }
  const docIri = `urn:wcdoc:sha256:${manifest.source_state_sha256}`;
  const triples: string[] = [
    ntTriple(docIri, RDF_TYPE, ntIri(`${WCDOC}Document`)),
    ntTriple(docIri, `${DCTERMS}identifier`, ntLiteral(manifest.document_id)),
    ntTriple(docIri, `${DCTERMS}title`, ntLiteral(manifest.title)),
    ntTriple(docIri, `${WCDOC}sourceStateSha256`, ntLiteral(manifest.source_state_sha256)),
    ntTriple(docIri, `${WCDOC}crdtEngine`, ntLiteral(manifest.crdt_engine)),
    ntTriple(docIri, `${WCDOC}fragmentName`, ntLiteral(manifest.fragment_name)),
    ntTriple(
      docIri,
      `${WCDOC}yjsEncodingVersion`,
      ntLiteral(String(manifest.yjs_encoding_version), XSD_INTEGER),
    ),
    ntTriple(
      docIri,
      `${WCDOC}fidelityBps`,
      ntLiteral(String(lossReport.summary.fidelity_bps), XSD_INTEGER),
    ),
    ntTriple(
      docIri,
      `${WCDOC}totalBlocks`,
      ntLiteral(String(lossReport.summary.total_blocks), XSD_INTEGER),
    ),
  ];

  if (manifest.exported_at_utc !== null) {
    triples.push(
      ntTriple(docIri, `${DCTERMS}created`, ntLiteral(manifest.exported_at_utc, XSD_DATETIME)),
    );
  }

  anchors.anchors.forEach((anchor, index) => {
    const anchorIri = `${docIri}:anchor:${index}`;
    triples.push(
      ntTriple(docIri, `${WCDOC}hasAnchor`, ntIri(anchorIri)),
      ntTriple(anchorIri, RDF_TYPE, ntIri(`${WCDOC}BlockAnchor`)),
      ntTriple(anchorIri, `${WCDOC}blockId`, ntLiteral(anchor.block_id)),
      ntTriple(anchorIri, `${WCDOC}sourceType`, ntLiteral(anchor.source_type)),
      ntTriple(
        anchorIri,
        `${WCDOC}markdownLineStart`,
        ntLiteral(String(anchor.markdown_line_start), XSD_INTEGER),
      ),
      ntTriple(
        anchorIri,
        `${WCDOC}markdownLineEnd`,
        ntLiteral(String(anchor.markdown_line_end), XSD_INTEGER),
      ),
    );
  });

  for (const att of manifest.attachments) {
    if (!SHA256_HEX_RE.test(att.sha256)) {
      throw new Error(`Invalid attachment sha256: ${att.sha256}`);
    }
    const attIri = `urn:wcdoc:attachment:sha256:${att.sha256}`;
    triples.push(
      ntTriple(docIri, `${WCDOC}hasAttachment`, ntIri(attIri)),
      ntTriple(attIri, RDF_TYPE, ntIri(`${WCDOC}Attachment`)),
      ntTriple(attIri, `${DCTERMS}identifier`, ntLiteral(att.id)),
      ntTriple(attIri, `${WCDOC}originalName`, ntLiteral(att.original_name)),
      ntTriple(attIri, `${WCDOC}mediaType`, ntLiteral(att.media_type)),
      ntTriple(attIri, `${WCDOC}sha256`, ntLiteral(att.sha256)),
      ntTriple(attIri, `${WCDOC}byteLength`, ntLiteral(String(att.byte_length), XSD_INTEGER)),
    );
  }

  comments.threads.forEach((thread, index) => {
    const threadIri = `${docIri}:thread:${index}`;
    triples.push(
      ntTriple(docIri, `${WCDOC}hasCommentThread`, ntIri(threadIri)),
      ntTriple(threadIri, RDF_TYPE, ntIri(`${WCDOC}CommentThread`)),
      ntTriple(threadIri, `${DCTERMS}identifier`, ntLiteral(thread.thread_id)),
      ntTriple(threadIri, `${WCDOC}blockId`, ntLiteral(thread.block_id)),
      ntTriple(
        threadIri,
        `${WCDOC}resolved`,
        ntLiteral(thread.resolved ? "true" : "false", XSD_BOOLEAN),
      ),
      ntTriple(
        threadIri,
        `${WCDOC}messageCount`,
        ntLiteral(String(thread.messages.length), XSD_INTEGER),
      ),
    );
  });

  triples.sort();
  return {
    documentIri: docIri,
    ntriples: `${triples.join("\n")}\n`,
    tripleCount: triples.length,
  };
}

/** Export raw Yjs CRDT state bytes into a NextGraph-compatible local-first CRDT + RDF envelope. */
export function exportYjsToNextGraphBridge(
  yjsStateBytes: Uint8Array,
  options: ExportOptions,
): NextGraphBridgeBundle {
  const result = convertYjsToInterchange(yjsStateBytes, options);
  return packageConversionToNextGraphBridge(yjsStateBytes, result);
}

/** Package an existing ConversionResult + its exact Yjs binary state into a NextGraph bridge bundle. */
export function packageConversionToNextGraphBridge(
  yjsStateBytes: Uint8Array,
  result: ConversionResult,
): NextGraphBridgeBundle {
  const actualStateSha = sha256Hex(yjsStateBytes);
  if (actualStateSha !== result.manifest.source_state_sha256) {
    throw new Error(
      `Yjs state digest mismatch: manifest=${result.manifest.source_state_sha256}, bytes=${actualStateSha}`,
    );
  }

  const rdf = emitNextGraphNTriples(result);
  const rdfBytes = Buffer.from(rdf.ntriples, "utf-8");

  const attachments: NextGraphEmbeddedAttachment[] = result.manifest.attachments.map((entry) => {
    const blob = result.attachmentBlobs.get(entry.relative_path);
    if (!blob) {
      throw new Error(`Missing attachment bytes for ${entry.relative_path}`);
    }
    const actualSha = sha256Hex(blob);
    if (actualSha !== entry.sha256 || blob.byteLength !== entry.byte_length) {
      throw new Error(`Attachment digest mismatch for ${entry.relative_path}`);
    }
    return {
      ...entry,
      content_base64: Buffer.from(blob).toString("base64"),
    };
  });

  const envelope: NextGraphEnvelope = {
    schema: "wc.nextgraph.bridge.v0.1",
    document_iri: rdf.documentIri,
    interchange_schema: result.manifest.schema,
    document_id: result.manifest.document_id,
    title: result.manifest.title,
    exported_at_utc: result.manifest.exported_at_utc,
    crdt: {
      engine: "yjs",
      fragment_name: result.manifest.fragment_name,
      yjs_encoding_version: result.manifest.yjs_encoding_version,
      state_sha256: actualStateSha,
      byte_length: yjsStateBytes.byteLength,
      state_base64: Buffer.from(yjsStateBytes).toString("base64"),
    },
    rdf: {
      format: "application/n-triples",
      file: "graph.nt",
      triple_count: rdf.tripleCount,
      sha256: sha256Hex(rdfBytes),
      byte_length: rdfBytes.byteLength,
    },
    interchange_manifest: result.manifest,
    comments: result.comments,
    loss_report: result.lossReport,
    attachments,
  };

  return { envelope, ntriples: rdf.ntriples };
}

/**
 * Reconstruct and cryptographically verify a wc.doc.interchange.v0.1 ConversionResult
 * from a NextGraph bridge bundle (envelope + graph.nt).
 */
export function importNextGraphBridgeToInterchange(
  bundle: NextGraphBridgeBundle,
  maxBytes: number = DEFAULT_MAX_INPUT_BYTES,
  maxTotalAttachmentBytes: number = DEFAULT_MAX_TOTAL_ATTACHMENT_BYTES,
): { readonly yjsStateBytes: Uint8Array; readonly conversion: ConversionResult } {
  const { envelope, ntriples } = bundle;
  if (envelope.schema !== "wc.nextgraph.bridge.v0.1") {
    throw new Error(`Unsupported NextGraph bridge schema: ${String(envelope.schema)}`);
  }
  if (envelope.interchange_schema !== "wc.doc.interchange.v0.1") {
    throw new Error(`Unsupported interchange schema: ${String(envelope.interchange_schema)}`);
  }
  if (envelope.crdt.engine !== "yjs") {
    throw new Error(`Unsupported CRDT engine: ${String(envelope.crdt.engine)}`);
  }

  // Verify RDF N-Triples digest first.
  const rdfBytes = Buffer.from(ntriples, "utf-8");
  if (rdfBytes.byteLength > maxBytes) {
    throw new Error(`RDF graph.nt exceeds hard limit of ${maxBytes} bytes.`);
  }
  const actualRdfSha = sha256Hex(rdfBytes);
  if (actualRdfSha !== envelope.rdf.sha256 || rdfBytes.byteLength !== envelope.rdf.byte_length) {
    throw new Error(
      `RDF graph.nt digest mismatch: expected ${envelope.rdf.sha256}, got ${actualRdfSha}`,
    );
  }

  // Decode and verify Yjs CRDT binary state.
  const yjsStateBytes = decodeStrictBase64(envelope.crdt.state_base64, maxBytes, "crdt.state_base64");
  const actualYjsSha = sha256Hex(yjsStateBytes);
  if (
    actualYjsSha !== envelope.crdt.state_sha256 ||
    yjsStateBytes.byteLength !== envelope.crdt.byte_length ||
    actualYjsSha !== envelope.interchange_manifest.source_state_sha256
  ) {
    throw new Error(
      `Yjs CRDT state digest mismatch: expected ${envelope.crdt.state_sha256}, got ${actualYjsSha}`,
    );
  }
  if (envelope.document_iri !== `urn:wcdoc:sha256:${actualYjsSha}`) {
    throw new Error(`Envelope document_iri does not match Yjs state digest: ${envelope.document_iri}`);
  }

  // Decode and verify embedded attachments with aggregate count and byte budgets.
  if (!Array.isArray(envelope.attachments)) {
    throw new Error("Envelope attachments must be an array.");
  }
  if (envelope.attachments.length > MAX_EMBEDDED_ATTACHMENTS) {
    throw new Error(
      `Envelope attachment count (${envelope.attachments.length}) exceeds hard limit of ${MAX_EMBEDDED_ATTACHMENTS}.`,
    );
  }
  const attachmentById = new Map<string, ResolvedAttachment>();
  const distinctDigestsByName = new Map<string, Set<string>>();
  for (const att of envelope.attachments) {
    const set = distinctDigestsByName.get(att.original_name) ?? new Set<string>();
    set.add(`${att.id}:${att.sha256}`);
    distinctDigestsByName.set(att.original_name, set);
  }
  const attachmentByUniqueName = new Map<string, ResolvedAttachment>();
  let totalDecodedAttachmentBytes = 0;
  for (const att of envelope.attachments) {
    const relMatch = ATTACHMENT_REL_RE.exec(att.relative_path);
    if (!relMatch || relMatch[1] !== att.sha256) {
      throw new Error(`Invalid or mismatched attachment relative_path: ${att.relative_path}`);
    }
    const remainingBudget = maxTotalAttachmentBytes - totalDecodedAttachmentBytes;
    if (remainingBudget < 0) {
      throw new Error(
        `Aggregate embedded attachment bytes exceed hard limit of ${maxTotalAttachmentBytes} bytes.`,
      );
    }
    const bytes = decodeStrictBase64(att.content_base64, remainingBudget, `attachment:${att.id}`);
    totalDecodedAttachmentBytes += bytes.byteLength;
    const actualSha = sha256Hex(bytes);
    if (actualSha !== att.sha256 || bytes.byteLength !== att.byte_length) {
      throw new Error(`Embedded attachment digest mismatch for ${att.id}`);
    }
    const resolved: ResolvedAttachment = {
      id: att.id,
      originalName: att.original_name,
      mediaType: att.media_type,
      bytes,
    };
    const existingById = attachmentById.get(att.id);
    if (existingById && sha256Hex(existingById.bytes) !== actualSha) {
      throw new Error(`Conflicting embedded attachments share id ${att.id}`);
    }
    attachmentById.set(att.id, resolved);
    if (distinctDigestsByName.get(att.original_name)?.size === 1) {
      attachmentByUniqueName.set(att.original_name, resolved);
    }
  }

  const resolveEmbeddedAttachment = (urlOrId: string): ResolvedAttachment | null => {
    const direct = attachmentById.get(urlOrId);
    if (direct) return direct;
    for (const seg of urlOrId.split("/")) {
      const bySeg = attachmentById.get(seg);
      if (bySeg) return bySeg;
    }
    const exactName = attachmentByUniqueName.get(urlOrId);
    if (exactName) return exactName;
    const tail = urlOrId.split("/").pop();
    return tail ? (attachmentByUniqueName.get(tail) ?? null) : null;
  };

  const conversion = convertYjsToInterchange(yjsStateBytes, {
    documentId: envelope.document_id,
    title: envelope.title,
    fragmentName: envelope.crdt.fragment_name,
    yjsEncodingVersion: envelope.crdt.yjs_encoding_version,
    exportedAtUtc: envelope.exported_at_utc,
    maxInputBytes: maxBytes,
    comments: envelope.comments.threads,
    pseudonymizeComments: false,
    ...(attachmentById.size > 0 ? { attachmentResolver: resolveEmbeddedAttachment } : {}),
  });

  // Verify every reproducible loss_report field against freshly converted Yjs blocks,
  // allowing only verified provenance ORPHAN_COMMENT_ANCHOR events to supplement them.
  const expectedLossJson = stableJson(envelope.loss_report);
  const expectedLossBuf = Buffer.from(expectedLossJson, "utf-8");
  const expectedLossDigest = envelope.interchange_manifest.files["loss-report.json"];
  if (
    sha256Hex(expectedLossBuf) !== expectedLossDigest.sha256 ||
    expectedLossBuf.byteLength !== expectedLossDigest.byte_length
  ) {
    throw new Error("Envelope loss_report does not match interchange_manifest digest.");
  }
  if (
    envelope.loss_report.schema !== "wc.doc.loss-report.v0.1" ||
    stableJson(envelope.loss_report.summary) !== stableJson(conversion.lossReport.summary) ||
    envelope.loss_report.sidecar_summary.preserved_threads !==
      conversion.lossReport.sidecar_summary.preserved_threads ||
    !Number.isInteger(envelope.loss_report.sidecar_summary.orphan_anchors) ||
    envelope.loss_report.sidecar_summary.orphan_anchors < 0
  ) {
    throw new Error("Envelope loss_report summary diverges from Yjs CRDT conversion.");
  }
  const suppliedNonOrphanEvents = envelope.loss_report.events.filter(
    (e) => !(e.severity === "sidecar" && e.code === "ORPHAN_COMMENT_ANCHOR"),
  );
  const suppliedOrphanEvents = envelope.loss_report.events.filter(
    (e) => e.severity === "sidecar" && e.code === "ORPHAN_COMMENT_ANCHOR",
  );
  if (
    stableJson(suppliedNonOrphanEvents) !== stableJson(conversion.lossReport.events) ||
    suppliedOrphanEvents.length !== envelope.loss_report.sidecar_summary.orphan_anchors
  ) {
    throw new Error("Envelope loss_report events diverge from Yjs CRDT conversion.");
  }

  // Preserve original pseudonymized flag on comments and verified provenance loss report.
  const restoredComments: CommentsDocument = envelope.comments.pseudonymized
    ? { ...conversion.comments, pseudonymized: true }
    : conversion.comments;
  const restoredCommentsBuf = Buffer.from(stableJson(restoredComments), "utf-8");
  const finalConversion: ConversionResult = {
    ...conversion,
    comments: restoredComments,
    lossReport: envelope.loss_report,
    manifest: {
      ...conversion.manifest,
      files: {
        ...conversion.manifest.files,
        "comments.json": {
          sha256: sha256Hex(restoredCommentsBuf),
          byte_length: restoredCommentsBuf.byteLength,
        },
        "loss-report.json": {
          sha256: sha256Hex(expectedLossBuf),
          byte_length: expectedLossBuf.byteLength,
        },
      },
    },
  };

  // Verify full interchange_manifest parity (covers files, attachments, and metadata).
  if (stableJson(envelope.interchange_manifest) !== stableJson(finalConversion.manifest)) {
    throw new Error("Envelope interchange_manifest diverges from Yjs CRDT conversion.");
  }

  // Verify recomputed RDF N-Triples match the bundled graph.nt byte-for-byte.
  const recomputedRdf = emitNextGraphNTriples(finalConversion);
  if (recomputedRdf.ntriples !== ntriples) {
    throw new Error("Bundled RDF graph.nt does not match canonical triples derived from Yjs state.");
  }

  return { yjsStateBytes, conversion: finalConversion };
}

/** Atomically write a NextGraph bridge bundle (envelope.json + graph.nt) without overwriting target. */
export function writeNextGraphBridgeBundle(targetDir: string, bundle: NextGraphBridgeBundle): void {
  const absTarget = resolve(targetDir);
  if (existsSync(absTarget)) {
    throw new Error(`Refused to overwrite existing NextGraph bridge target: ${absTarget}`);
  }
  const parentDir = dirname(absTarget);
  const stageDir = join(
    parentDir,
    `.${basename(absTarget)}.ng-staging-${randomBytes(8).toString("hex")}`,
  );
  mkdirSync(stageDir, { recursive: false, mode: 0o700 });
  try {
    writeFileSync(join(stageDir, "envelope.json"), stableJson(bundle.envelope), { flag: "wx" });
    writeFileSync(join(stageDir, "graph.nt"), bundle.ntriples, { flag: "wx" });
    if (existsSync(absTarget)) {
      throw new Error(`Target NextGraph bridge path appeared during staging: ${absTarget}`);
    }
    renameSync(stageDir, absTarget);
  } catch (err) {
    rmSync(stageDir, { recursive: true, force: true });
    throw err;
  }
}

/** Reject symlinks portably (lstatSync + O_NOFOLLOW|O_NONBLOCK) and read bounded UTF-8 bytes from the same fd. */
function readRegularFileUtf8Bounded(filePath: string, maxBytes: number): string {
  const preStat = lstatSync(filePath);
  if (!preStat.isFile() || preStat.isSymbolicLink()) {
    throw new Error(`NextGraph bridge entry is not a regular non-symlink file: ${basename(filePath)}`);
  }
  const flags =
    fsConstants.O_RDONLY |
    (fsConstants.O_NOFOLLOW ?? 0) |
    (fsConstants.O_NONBLOCK ?? 0);
  let fd: number;
  try {
    fd = openSync(filePath, flags);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ELOOP") {
      throw new Error(`NextGraph bridge entry is not a regular non-symlink file: ${basename(filePath)}`);
    }
    throw err;
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      throw new Error(`NextGraph bridge entry is not a regular non-symlink file: ${basename(filePath)}`);
    }
    if (st.size > maxBytes) {
      throw new Error(`NextGraph bridge file ${basename(filePath)} exceeds ${maxBytes} bytes.`);
    }
    const chunks: Buffer[] = [];
    let total = 0;
    const chunkSize = 64 * 1024;
    while (true) {
      const buf = Buffer.allocUnsafe(Math.min(chunkSize, maxBytes + 1 - total));
      const n = readSync(fd, buf, 0, buf.length, null);
      if (n === 0) break;
      total += n;
      if (total > maxBytes) {
        throw new Error(`NextGraph bridge file ${basename(filePath)} exceeds ${maxBytes} bytes.`);
      }
      chunks.push(buf.subarray(0, n));
    }
    return Buffer.concat(chunks, total).toString("utf-8");
  } finally {
    closeSync(fd);
  }
}

/** Read and verify an on-disk NextGraph bridge directory (rejects symlinks, FIFOs, and oversized files). */
export function readNextGraphBridgeBundle(
  bundleDir: string,
  maxBytes: number = DEFAULT_MAX_ENVELOPE_BYTES,
): NextGraphBridgeBundle {
  const absDir = resolve(bundleDir);
  const rootStat = lstatSync(absDir);
  if (!rootStat.isDirectory() || rootStat.isSymbolicLink()) {
    throw new Error(`NextGraph bridge root is not a real non-symlink directory: ${absDir}`);
  }

  const envelopeRaw = readRegularFileUtf8Bounded(join(absDir, "envelope.json"), maxBytes);
  const ntriples = readRegularFileUtf8Bounded(join(absDir, "graph.nt"), maxBytes);
  const envelope = JSON.parse(envelopeRaw) as NextGraphEnvelope;
  return { envelope, ntriples };
}
