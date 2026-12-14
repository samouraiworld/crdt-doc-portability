/**
 * NextGraph SDK adapter for mounting and reading wc.nextgraph.bridge.v0.1 bundles
 * against live NextGraph JS/TS SDK sessions (`nextgraph` / `@ng-org/web`).
 *
 * Keeps the core converter package free of native/WASM peer dependencies while matching
 * the exact NextGraph App Protocol method signatures:
 *   - doc_create(session_id, crdt, class_name, destination, store_type, store_repo)
 *   - discrete_update(session_id, update, heads, crdt, nuri)
 *   - sparql_update(session_id, sparql, nuri)
 *   - update_header(session_id, nuri, title, about)
 *   - fetch_header(session_id, nuri)
 *   - doc_subscribe(repo_o, session_id, callback)
 */

import { createHash } from "node:crypto";

import { convertYjsToInterchange } from "./bundle_writer.js";
import { BIDI_AND_ZW_RE } from "./markdown_emitter.js";
import {
  importNextGraphBridgeToInterchange,
  type NextGraphBridgeBundle,
} from "./nextgraph_bridge.js";
import type { ConversionResult } from "./types.js";
import { DEFAULT_MAX_INPUT_BYTES } from "./yjs_loader.js";

// Strict RFC 3987 / NextGraph NURI allowlist (rejects ASCII controls, NUL, angle brackets, braces, quotes, whitespace).
const SAFE_NURI_RE =
  /^(?:did:ng:[A-Za-z0-9:._-]+|urn:[A-Za-z0-9:._-]+|https?:\/\/[^\x00-\x20\x7f<>"{}|\\^`]+)$/;

export type NextGraphYjsCrdt = "YXml" | "YMap" | "YText" | "YArray";

export interface NextGraphHeader {
  readonly title?: string | null;
  readonly about?: string | null;
}

export interface NextGraphSubscribeEvent {
  readonly V0?: {
    readonly State?: {
      readonly discrete?: {
        readonly YXml?: Uint8Array;
        readonly YMap?: Uint8Array;
        readonly YText?: Uint8Array;
        readonly YArray?: Uint8Array;
      };
    };
  };
}

/** Structural subset of the official `nextgraph` / `@ng-org/web` SDK surface. */
export interface NextGraphSdkClient {
  doc_create(
    sessionId: unknown,
    crdt: NextGraphYjsCrdt | "Graph",
    className: string,
    destination: string,
    storeType: unknown,
    storeRepo: unknown,
  ): Promise<string>;
  discrete_update(
    sessionId: unknown,
    update: Uint8Array,
    heads: readonly string[],
    crdt: NextGraphYjsCrdt,
    nuri: string,
  ): Promise<void>;
  sparql_update(sessionId: unknown, sparql: string, nuri: string): Promise<unknown>;
  update_header(
    sessionId: unknown,
    nuri: string,
    title: string | null,
    about: string | null,
  ): Promise<void>;
  fetch_header(sessionId: unknown, nuri: string): Promise<NextGraphHeader | null>;
  doc_subscribe(
    repoO: string,
    sessionId: unknown,
    callback: (event: NextGraphSubscribeEvent) => void,
  ): Promise<() => void | Promise<void>>;
}

export interface MountToNextGraphOptions {
  readonly crdt?: NextGraphYjsCrdt;
  readonly className?: string;
  readonly destination?: string;
  readonly storeType?: unknown;
  readonly storeRepo?: unknown;
  readonly heads?: readonly string[];
  readonly about?: string | null;
}

export interface MountedNextGraphDocument {
  readonly docNuri: string;
  readonly crdt: NextGraphYjsCrdt;
  readonly stateSha256: string;
  readonly rdfSha256: string;
  readonly tripleCount: number;
  readonly sparqlUpdate: string;
}

function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

/** Validate a NextGraph NURI / graph IRI before interpolating into SPARQL GRAPH <...>. */
export function validateNextGraphNuri(nuri: string): string {
  const trimmed = nuri.trim();
  if (!trimmed || trimmed !== nuri || !SAFE_NURI_RE.test(trimmed)) {
    throw new Error(`Refused unsafe NextGraph NURI for SPARQL graph binding: ${JSON.stringify(nuri)}`);
  }
  return trimmed;
}

// Strict canonical bridge N-Triples subset grammar (IRI subjects/predicates, IRI or escaped
// string literal objects; restricts \u and \U escapes to valid Unicode scalar values excluding surrogates).
const NT_IRI_PART = "<[A-Za-z][A-Za-z0-9+.-]*:[^\\x00-\\x20\\x7f<>\"{}|\\\\^`]+>";
const NT_BMP_SCALAR = "(?:[0-9A-Ca-cEeFf][0-9A-Fa-f]{3}|[Dd][0-7][0-9A-Fa-f]{2})";
const NT_U8_SCALAR = `(?:00${NT_BMP_SCALAR}|(?:0[1-9A-Fa-f]|10)[0-9A-Fa-f]{4})`;
const NT_LIT_PART =
  `"(?:[^"\\\\\\x00-\\x1f\\x7f]|\\\\(?:["'\\\\tbnrf]|u${NT_BMP_SCALAR}|U00${NT_U8_SCALAR}))*"(?:\\^\\^` +
  NT_IRI_PART +
  "|@[a-zA-Z]+(?:-[a-zA-Z0-9]+)*)?";
const STRICT_NTRIPLE_LINE_RE = new RegExp(
  `^${NT_IRI_PART} ${NT_IRI_PART} (?:${NT_IRI_PART}|${NT_LIT_PART}) \\.$`,
);

// SPARQL 1.1 §19.2 processes \uXXXX / \UXXXXXXXX codepoint escapes BEFORE lexing,
// so escapes decoding to quotes, backslashes, braces, angle brackets, or CR/LF could break out of a literal.
const SPARQL_DANGEROUS_CODEPOINT_ESCAPES = new Set([
  0x0a, // \n
  0x0d, // \r
  0x22, // "
  0x27, // '
  0x3c, // <
  0x3e, // >
  0x5c, // \
  0x7b, // {
  0x7d, // }
]);

function hasDangerousSparqlUnicodeEscape(line: string): boolean {
  // Walk escapes sequentially so escaped literal backslashes (e.g. `\\u0022`) are skipped cleanly,
  // while actual SPARQL 1.1 §19.2 `\uXXXX` / `\UXXXXXXXX` codepoint escapes are inspected.
  for (let i = 0; i < line.length; i += 1) {
    if (line[i] !== "\\") continue;
    const next = line[i + 1];
    if (next === "\\") {
      i += 1;
      continue;
    }
    if (next === "u" && i + 5 < line.length) {
      const hex = line.slice(i + 2, i + 6);
      if (/^[0-9A-Fa-f]{4}$/.test(hex)) {
        const cp = Number.parseInt(hex, 16);
        if (SPARQL_DANGEROUS_CODEPOINT_ESCAPES.has(cp)) return true;
        i += 5;
        continue;
      }
    } else if (next === "U" && i + 9 < line.length) {
      const hex = line.slice(i + 2, i + 10);
      if (/^[0-9A-Fa-f]{8}$/.test(hex)) {
        const cp = Number.parseInt(hex, 16);
        if (SPARQL_DANGEROUS_CODEPOINT_ESCAPES.has(cp)) return true;
        i += 9;
        continue;
      }
    }
  }
  return false;
}

function parseAndValidateBridgeTriples(bundle: NextGraphBridgeBundle): readonly string[] {
  const rdfBytes = Buffer.from(bundle.ntriples, "utf-8");
  const actualRdfSha = sha256Hex(new Uint8Array(rdfBytes));
  if (actualRdfSha !== bundle.envelope.rdf.sha256) {
    throw new Error(
      `Refused tampered bridge bundle: expected RDF SHA-256 ${bundle.envelope.rdf.sha256}, got ${actualRdfSha}.`,
    );
  }
  if (rdfBytes.byteLength !== bundle.envelope.rdf.byte_length) {
    throw new Error(
      `Refused tampered bridge bundle: expected RDF byte_length ${bundle.envelope.rdf.byte_length}, got ${rdfBytes.byteLength}.`,
    );
  }
  const lines = bundle.ntriples
    .split("\n")
    .filter((line) => line.length > 0);
  if (lines.length === 0 || lines.length !== bundle.envelope.rdf.triple_count) {
    throw new Error(
      `Refused tampered bridge bundle: expected ${bundle.envelope.rdf.triple_count} RDF triples, got ${lines.length}.`,
    );
  }
  for (const line of lines) {
    if (!STRICT_NTRIPLE_LINE_RE.test(line) || hasDangerousSparqlUnicodeEscape(line)) {
      throw new Error(
        `Invalid N-Triples statement refused before SPARQL update: ${JSON.stringify(line.slice(0, 64))}`,
      );
    }
  }
  return lines;
}

/**
 * Wrap a bridge bundle's validated W3C RDF 1.1 N-Triples into a SPARQL 1.1 INSERT DATA
 * update targeting the NextGraph document's named graph.
 */
export function buildSparqlInsertFromBridge(docNuri: string, bundle: NextGraphBridgeBundle): string {
  const safeNuri = validateNextGraphNuri(docNuri);
  const lines = parseAndValidateBridgeTriples(bundle);
  // Bind the NextGraph NURI to the content-addressed wc.doc.interchange document IRI.
  const docIri = validateNextGraphNuri(bundle.envelope.document_iri);
  const linkTriple = `<${safeNuri}> <https://workspacecommons.org/ns/wcdoc/v0.1#interchangeDocument> <${docIri}> .`;
  const body = [linkTriple, ...lines].map((l) => `    ${l}`).join("\n");
  return `INSERT DATA {\n  GRAPH <${safeNuri}> {\n${body}\n  }\n}\n`;
}

/**
 * Mount a verified NextGraph bridge bundle into an active NextGraph SDK session:
 * 1. Validates full bundle integrity (Yjs SHA-256 + byte_length, document_iri, manifest SHA,
 *    RDF SHA-256 + byte_length + triple_count + strict N-Triples grammar) BEFORE any SDK mutation.
 * 2. Creates a YXml (or chosen Yjs CRDT) document via `doc_create`.
 * 3. Applies the exact Yjs binary state via `discrete_update`.
 * 4. Sets document title/about metadata via `update_header`.
 * 5. Inserts the W3C RDF 1.1 metadata graph via `sparql_update`.
 */
export async function mountBridgeToNextGraphSession(
  sdk: NextGraphSdkClient,
  sessionId: unknown,
  bundle: NextGraphBridgeBundle,
  options: MountToNextGraphOptions = {},
): Promise<MountedNextGraphDocument> {
  const crdt: NextGraphYjsCrdt = options.crdt ?? "YXml";
  const className = options.className ?? "data:container";
  const destination = options.destination ?? "store";

  // Bound raw input sizes BEFORE cloning the caller-owned envelope to prevent OOM allocation.
  const maxBase64Chars = Math.ceil(DEFAULT_MAX_INPUT_BYTES / 3) * 4;
  if (
    typeof bundle.ntriples !== "string" ||
    bundle.ntriples.length > DEFAULT_MAX_INPUT_BYTES ||
    typeof bundle.envelope?.crdt?.state_base64 !== "string" ||
    bundle.envelope.crdt.state_base64.length > maxBase64Chars
  ) {
    throw new Error("Refused oversized bridge bundle before NextGraph SDK snapshot.");
  }

  // Snapshot caller-owned bundle fields BEFORE any async SDK await so concurrent mutations
  // cannot invalidate preflight verification between doc_create and sparql_update.
  const frozenBundle: NextGraphBridgeBundle = {
    ntriples: String(bundle.ntriples),
    envelope: JSON.parse(JSON.stringify(bundle.envelope)),
  };

  if (frozenBundle.envelope.crdt.yjs_encoding_version !== 1) {
    throw new Error(
      `Refused mounting Yjs v${frozenBundle.envelope.crdt.yjs_encoding_version} state: NextGraph discrete_update expects Yjs v1 encoding.`,
    );
  }

  // 1. Pre-validate all RDF digests, counts, and strict SPARQL-safe N-Triples grammar first
  // so hostile SPARQL syntax / codepoint escapes are always rejected immediately.
  parseAndValidateBridgeTriples(frozenBundle);

  // 2. Verify full CRDT -> interchange_manifest -> canonical RDF graph derivation BEFORE any SDK call.
  // This closes manifest/title tampering, strict base64 validation, and unrelated-RDF injection.
  try {
    importNextGraphBridgeToInterchange(frozenBundle);
  } catch (err) {
    throw new Error(
      `Refused mounting tampered bridge bundle: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  const yjsBytes = new Uint8Array(Buffer.from(frozenBundle.envelope.crdt.state_base64, "base64"));
  if (yjsBytes.byteLength === 0 || yjsBytes.byteLength > DEFAULT_MAX_INPUT_BYTES) {
    throw new Error(
      `Refused invalid bridge Yjs payload size: ${yjsBytes.byteLength} bytes.`,
    );
  }
  if (yjsBytes.byteLength !== frozenBundle.envelope.crdt.byte_length) {
    throw new Error(
      `Refused tampered bridge bundle: expected Yjs byte_length ${frozenBundle.envelope.crdt.byte_length}, got ${yjsBytes.byteLength}.`,
    );
  }
  const actualSha = sha256Hex(yjsBytes);
  if (actualSha !== frozenBundle.envelope.crdt.state_sha256) {
    throw new Error(
      `Refused mounting tampered bridge bundle: expected Yjs SHA-256 ${frozenBundle.envelope.crdt.state_sha256}, got ${actualSha}.`,
    );
  }
  if (actualSha !== frozenBundle.envelope.interchange_manifest.source_state_sha256) {
    throw new Error(
      `Refused mounting tampered bridge bundle: expected manifest source_state_sha256 ${frozenBundle.envelope.interchange_manifest.source_state_sha256}, got ${actualSha}.`,
    );
  }
  const expectedDocIri = `urn:wcdoc:sha256:${actualSha}`;
  if (frozenBundle.envelope.document_iri !== expectedDocIri) {
    throw new Error(
      `Refused tampered bridge bundle: document_iri ${frozenBundle.envelope.document_iri} does not match ${expectedDocIri}.`,
    );
  }

  const safeTitle = frozenBundle.envelope.title.replace(BIDI_AND_ZW_RE, "");

  const rawNuri = await sdk.doc_create(
    sessionId,
    crdt,
    className,
    destination,
    options.storeType ?? null,
    options.storeRepo ?? null,
  );
  const docNuri = validateNextGraphNuri(rawNuri);

  await sdk.discrete_update(sessionId, yjsBytes, options.heads ?? [], crdt, docNuri);
  await sdk.update_header(
    sessionId,
    docNuri,
    safeTitle,
    options.about ?? `Imported from wc.doc.interchange.v0.1 (${frozenBundle.envelope.document_id})`,
  );

  const sparqlUpdate = buildSparqlInsertFromBridge(docNuri, frozenBundle);
  await sdk.sparql_update(sessionId, sparqlUpdate, docNuri);

  return {
    docNuri,
    crdt,
    stateSha256: actualSha,
    rdfSha256: frozenBundle.envelope.rdf.sha256,
    tripleCount: frozenBundle.envelope.rdf.triple_count + 1,
    sparqlUpdate,
  };
}

export interface ExportFromNextGraphOptions {
  readonly documentId?: string;
  readonly exportedAtUtc?: string | null;
  readonly expectedStateSha256?: string;
  readonly crdt?: NextGraphYjsCrdt;
  readonly fragmentName?: string;
  readonly yjsEncodingVersion?: 1 | 2;
  readonly timeoutMs?: number;
}

/**
 * Read back a NextGraph Yjs document from an active session and convert it into a
 * verified wc.doc.interchange.v0.1 ConversionResult with optional SHA-256 parity check.
 */
export async function exportNextGraphDocToInterchange(
  sdk: NextGraphSdkClient,
  sessionId: unknown,
  docNuri: string,
  options: ExportFromNextGraphOptions = {},
): Promise<{
  readonly docNuri: string;
  readonly yjsStateBytes: Uint8Array;
  readonly conversion: ConversionResult;
}> {
  const safeNuri = validateNextGraphNuri(docNuri);
  const crdt: NextGraphYjsCrdt = options.crdt ?? "YXml";
  const timeoutMs = options.timeoutMs ?? 5000;

  const safeUnsubscribe = (fn: (() => void | Promise<void>) | undefined) => {
    if (!fn) return;
    try {
      void Promise.resolve(fn()).catch(() => undefined);
    } catch {
      // Never let synchronous unsubscribe exceptions mask the primary result/error.
    }
  };

  const yjsBytes = await new Promise<Uint8Array>((resolveBytes, rejectBytes) => {
    let settled = false;
    let unsubscribe: (() => void | Promise<void>) | undefined;

    const finish = (fn: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      safeUnsubscribe(unsubscribe);
      unsubscribe = undefined;
      fn();
    };

    const timer = setTimeout(() => {
      finish(() =>
        rejectBytes(
          new Error(`Timed out after ${timeoutMs}ms waiting for NextGraph ${crdt} state.`),
        ),
      );
    }, timeoutMs);

    sdk
      .doc_subscribe(safeNuri, sessionId, (event) => {
        const state = event?.V0?.State?.discrete?.[crdt];
        if (state instanceof Uint8Array && state.byteLength > 0) {
          if (state.byteLength > DEFAULT_MAX_INPUT_BYTES) {
            finish(() =>
              rejectBytes(
                new Error(
                  `NextGraph ${crdt} state exceeds ${DEFAULT_MAX_INPUT_BYTES}-byte limit (${state.byteLength} bytes).`,
                ),
              ),
            );
            return;
          }
          finish(() => resolveBytes(new Uint8Array(state)));
        }
      })
      .then((unsub) => {
        if (settled) {
          safeUnsubscribe(unsub);
        } else {
          unsubscribe = unsub;
        }
      })
      .catch((err) => {
        finish(() => rejectBytes(err instanceof Error ? err : new Error(String(err))));
      });
  });

  if (options.expectedStateSha256) {
    const actualSha = sha256Hex(yjsBytes);
    if (actualSha !== options.expectedStateSha256) {
      throw new Error(
        `NextGraph readback Yjs SHA-256 mismatch: expected ${options.expectedStateSha256}, got ${actualSha}.`,
      );
    }
  }

  const header = await new Promise<NextGraphHeader | null>((resolveHeader, rejectHeader) => {
    let done = false;
    const timer = setTimeout(() => {
      if (!done) {
        done = true;
        rejectHeader(new Error(`Timed out after ${timeoutMs}ms fetching NextGraph document header.`));
      }
    }, timeoutMs);
    sdk
      .fetch_header(sessionId, safeNuri)
      .then((h) => {
        if (!done) {
          done = true;
          clearTimeout(timer);
          resolveHeader(h);
        }
      })
      .catch((err) => {
        if (!done) {
          done = true;
          clearTimeout(timer);
          rejectHeader(err instanceof Error ? err : new Error(String(err)));
        }
      });
  });
  const title = header?.title?.trim() || "Untitled NextGraph Document";
  const conversion = convertYjsToInterchange(yjsBytes, {
    documentId: options.documentId ?? safeNuri,
    title,
    exportedAtUtc: options.exportedAtUtc ?? null,
    ...(options.fragmentName !== undefined ? { fragmentName: options.fragmentName } : {}),
    ...(options.yjsEncodingVersion !== undefined
      ? { yjsEncodingVersion: options.yjsEncodingVersion }
      : {}),
  });

  return {
    docNuri: safeNuri,
    yjsStateBytes: yjsBytes,
    conversion,
  };
}

/**
 * Deterministic in-memory NextGraph SDK implementation for offline protocol testing
 * and local round-trip verification when no NextGraph daemon (`ngd`) is running.
 */
export class InMemoryNextGraphSdk implements NextGraphSdkClient {
  private counter = 0;
  private readonly docs = new Map<
    string,
    {
      crdt: NextGraphYjsCrdt | "Graph";
      yjsBytes: Uint8Array | null;
      header: NextGraphHeader;
      sparqlLog: string[];
    }
  >();

  async doc_create(
    _sessionId: unknown,
    crdt: NextGraphYjsCrdt | "Graph",
    _className: string,
    _destination: string,
    _storeType: unknown,
    _storeRepo: unknown,
  ): Promise<string> {
    this.counter += 1;
    const nuri = `did:ng:o:local_test_doc_${this.counter}`;
    this.docs.set(nuri, {
      crdt,
      yjsBytes: null,
      header: {},
      sparqlLog: [],
    });
    return nuri;
  }

  async discrete_update(
    _sessionId: unknown,
    update: Uint8Array,
    _heads: readonly string[],
    crdt: NextGraphYjsCrdt,
    nuri: string,
  ): Promise<void> {
    const entry = this.docs.get(nuri);
    if (!entry) throw new Error(`Unknown NextGraph document NURI: ${nuri}`);
    if (entry.crdt !== crdt) {
      throw new Error(`CRDT mismatch for ${nuri}: expected ${entry.crdt}, got ${crdt}`);
    }
    entry.yjsBytes = new Uint8Array(update);
  }

  async sparql_update(_sessionId: unknown, sparql: string, nuri: string): Promise<void> {
    const entry = this.docs.get(nuri);
    if (!entry) throw new Error(`Unknown NextGraph document NURI: ${nuri}`);
    entry.sparqlLog.push(sparql);
  }

  async update_header(
    _sessionId: unknown,
    nuri: string,
    title: string | null,
    about: string | null,
  ): Promise<void> {
    const entry = this.docs.get(nuri);
    if (!entry) throw new Error(`Unknown NextGraph document NURI: ${nuri}`);
    entry.header = { title, about };
  }

  async fetch_header(_sessionId: unknown, nuri: string): Promise<NextGraphHeader | null> {
    return this.docs.get(nuri)?.header ?? null;
  }

  async doc_subscribe(
    repoO: string,
    _sessionId: unknown,
    callback: (event: NextGraphSubscribeEvent) => void,
  ): Promise<() => void> {
    const entry = this.docs.get(repoO);
    if (!entry || !entry.yjsBytes || entry.crdt === "Graph") {
      throw new Error(`No discrete CRDT state available for ${repoO}`);
    }
    const discrete = { [entry.crdt]: new Uint8Array(entry.yjsBytes) };
    queueMicrotask(() => {
      callback({ V0: { State: { discrete } } });
    });
    return () => undefined;
  }

  getSparqlLog(nuri: string): readonly string[] {
    return this.docs.get(nuri)?.sparqlLog ?? [];
  }
}
