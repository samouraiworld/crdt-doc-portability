/** Shared types for Workspace Commons Document Interchange v0.1 (MIT). */

export type LossSeverity = "degraded" | "dropped" | "sidecar" | "security";

export interface LossEvent {
  readonly severity: LossSeverity;
  readonly code: string;
  readonly block_id: string;
  readonly source_type: string;
  readonly detail: string;
}

export interface LossSummary {
  readonly total_blocks: number;
  readonly lossless_blocks: number;
  readonly degraded_blocks: number;
  readonly dropped_blocks: number;
  readonly fidelity_bps: number;
  readonly fidelity_ratio: string;
}

export interface SidecarSummary {
  readonly preserved_threads: number;
  readonly orphan_anchors: number;
}

export interface LossReport {
  readonly schema: "wc.doc.loss-report.v0.1";
  readonly summary: LossSummary;
  readonly sidecar_summary: SidecarSummary;
  readonly events: readonly LossEvent[];
}

export interface BlockAnchor {
  readonly block_id: string;
  readonly source_type: string;
  readonly markdown_line_start: number;
  readonly markdown_line_end: number;
}

export interface AnchorsDocument {
  readonly schema: "wc.doc.anchors.v0.1";
  readonly anchors: readonly BlockAnchor[];
}

export interface CommentMessage {
  readonly message_id: string;
  readonly author_ref: string;
  readonly created_at_utc: string;
  readonly body: string;
}

export interface CommentThread {
  readonly thread_id: string;
  readonly block_id: string;
  readonly utf16_start: number;
  readonly utf16_end: number;
  readonly resolved: boolean;
  readonly messages: readonly CommentMessage[];
}

export interface CommentsDocument {
  readonly schema: "wc.doc.comments.v0.1";
  readonly pseudonymized: boolean;
  readonly threads: readonly CommentThread[];
}

export interface ResolvedAttachment {
  readonly id: string;
  readonly originalName: string;
  readonly mediaType: string;
  readonly bytes: Uint8Array;
}

export type AttachmentResolver = (urlOrId: string) => ResolvedAttachment | null;

export interface AttachmentManifestEntry {
  readonly id: string;
  readonly original_name: string;
  readonly media_type: string;
  readonly relative_path: string;
  readonly sha256: string;
  readonly byte_length: number;
}

export interface FileDigest {
  readonly sha256: string;
  readonly byte_length: number;
}

export interface InterchangeManifest {
  readonly schema: "wc.doc.interchange.v0.1";
  readonly source_editor: string;
  readonly source_schema_version: string;
  readonly crdt_engine: "yjs";
  readonly fragment_name: string;
  readonly yjs_encoding_version: 1 | 2;
  readonly source_state_sha256: string;
  readonly document_id: string;
  readonly title: string;
  readonly exported_at_utc: string | null;
  readonly files: {
    readonly "document.md": FileDigest;
    readonly "anchors.json": FileDigest;
    readonly "comments.json": FileDigest;
    readonly "loss-report.json": FileDigest;
  };
  readonly attachments: readonly AttachmentManifestEntry[];
}

export interface ExportOptions {
  readonly documentId: string;
  readonly title: string;
  readonly fragmentName?: string;
  readonly yjsEncodingVersion?: 1 | 2;
  readonly exportedAtUtc?: string | null;
  readonly maxInputBytes?: number;
  readonly maxYjsStructs?: number;
  readonly maxBlockDepth?: number;
  readonly attachmentResolver?: AttachmentResolver;
  readonly comments?: readonly CommentThread[];
  readonly pseudonymizeComments?: boolean;
  readonly pseudonymSalt?: string;
}

export interface ConversionResult {
  readonly manifest: InterchangeManifest;
  readonly markdown: string;
  readonly anchors: AnchorsDocument;
  readonly comments: CommentsDocument;
  readonly lossReport: LossReport;
  readonly attachmentBlobs: ReadonlyMap<string, Uint8Array>;
}
