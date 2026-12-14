/** Deterministic, iterative CommonMark/GFM emitter with URI, HTML, Markdown, and Bidi defenses. */

import { createHash } from "node:crypto";

import type { LossTracker } from "./loss_tracker.js";
import type {
  AttachmentManifestEntry,
  AttachmentResolver,
  BlockAnchor,
} from "./types.js";
import type { RawBlockNode } from "./yjs_loader.js";

// Unicode Bidi overrides (Trojan Source, incl. U+061C Arabic Letter Mark), invisible/zero-width
// format controls (incl. U+00AD soft hyphen, U+034F CGJ, U+180E, U+FFF9-FFFB), and Unicode Tag
// characters (U+E0000-E007F, used for ASCII smuggling).
export const BIDI_AND_ZW_RE =
  /[\u00AD\u034F\u061C\u180E\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF\uFFF9-\uFFFB\u{E0000}-\u{E007F}]/gu;

const SAFE_URL_SCHEMES = new Set(["https:", "http:", "mailto:"]);
export const ALLOWED_ATTACHMENT_EXTS = new Set([
  "png",
  "jpg",
  "jpeg",
  "webp",
  "gif",
  "pdf",
  "txt",
  "csv",
  "json",
  "bin",
]);

export const DEFAULT_MAX_ATTACHMENTS = 256;
export const DEFAULT_MAX_TOTAL_ATTACHMENT_BYTES = 64 * 1024 * 1024;

const SAFE_LANG_RE = /^[A-Za-z0-9_.+-]{1,32}$/;

function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function selectAllowedExt(originalName: string, mediaType: string): string {
  const dot = originalName.lastIndexOf(".");
  if (dot > 0 && dot < originalName.length - 1) {
    const ext = originalName.slice(dot + 1).toLowerCase();
    if (ALLOWED_ATTACHMENT_EXTS.has(ext)) {
      return ext;
    }
  }
  const byMime: Record<string, string> = {
    "image/png": "png",
    "image/jpeg": "jpg",
    "image/webp": "webp",
    "image/gif": "gif",
    "application/pdf": "pdf",
    "text/plain": "txt",
    "text/csv": "csv",
    "application/json": "json",
  };
  return byMime[mediaType.toLowerCase()] ?? "bin";
}

function stripBidiControls(
  raw: string,
  blockId: string,
  sourceType: string,
  tracker: LossTracker,
): string {
  if (!BIDI_AND_ZW_RE.test(raw)) return raw;
  BIDI_AND_ZW_RE.lastIndex = 0;
  tracker.recordEvent(
    "security",
    "BIDI_CONTROL_PRESENT",
    blockId,
    sourceType,
    "Removed Unicode bidirectional or zero-width format control characters.",
  );
  return raw.replace(BIDI_AND_ZW_RE, "");
}

/** Escape raw HTML AND CommonMark structural punctuation in prose text nodes. */
function sanitizeProseText(
  raw: string,
  blockId: string,
  sourceType: string,
  tracker: LossTracker,
): string {
  const cleaned = stripBidiControls(raw, blockId, sourceType, tracker).replace(/\r\n?|\n/g, "\n");
  // Escape HTML angle brackets AND CommonMark punctuation so raw prose cannot inject
  // active Markdown links, remote images (tracking pixels), or raw HTML.
  return cleaned
    .replace(/\\/g, "\\\\")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/([`*_[\]()!~])/g, "\\$1");
}

/** Escape CommonMark/GFM block-starting markers & table delimiter rows at paragraph line start. */
function escapeParagraphLineStart(line: string): string {
  // Prevent a plain paragraph line like `---|---` or `:---:` from forming a GFM table.
  if (/^[ \t]*\|?[ \t]*:?-{1,}:?[ \t]*(?:\|[ \t:|:-]*)?$/.test(line)) {
    return line.replace(/^([ \t]*)([-:|])/, "$1\\$2");
  }
  return line.replace(
    /^([ \t]*)(#{1,6}(?=[ \t]|$)|[-+=]+(?=[ \t]|$)|\||(\d{1,9})([.)])(?=[ \t]|$))/,
    (_m, lead: string, marker: string, digits?: string, delim?: string) => {
      if (digits && delim) {
        return `${lead}${digits}\\${delim}`;
      }
      return `${lead}\\${marker}`;
    },
  );
}

function sanitizeLabelText(
  raw: string,
  blockId: string,
  sourceType: string,
  tracker: LossTracker,
): string {
  return sanitizeProseText(raw, blockId, sourceType, tracker).replace(/\r\n?|\n/g, " ");
}

function validateLinkUrl(
  rawHref: string,
  blockId: string,
  sourceType: string,
  tracker: LossTracker,
): string | null {
  const bidiClean = stripBidiControls(rawHref, blockId, sourceType, tracker).trim();
  if (!bidiClean) return null;

  // Reject ASCII control characters / whitespace inside link destination
  if (/[\x00-\x20\x7f]/.test(bidiClean)) {
    tracker.recordEvent(
      "security",
      "UNSAFE_URL_SCHEME",
      blockId,
      sourceType,
      "Link destination with control characters or whitespace neutralized.",
    );
    return null;
  }

  // Reject HTML character references in URL destinations so Markdown parsers cannot
  // decode entities (e.g. javascript&#58;alert(1)) into prohibited schemes after validation.
  if (/&(?:#[0-9]+|#[xX][0-9a-fA-F]+|[a-zA-Z][a-zA-Z0-9]+);/.test(bidiClean)) {
    tracker.recordEvent(
      "security",
      "UNSAFE_URL_SCHEME",
      blockId,
      sourceType,
      "Link destination containing HTML character references neutralized.",
    );
    return null;
  }

  // Reject malformed percent-encoding (never allow bypass via invalid %XX)
  let decoded: string;
  try {
    decoded = decodeURIComponent(bidiClean);
  } catch {
    tracker.recordEvent(
      "security",
      "UNSAFE_URL_SCHEME",
      blockId,
      sourceType,
      "Malformed percent-encoded link destination neutralized.",
    );
    return null;
  }

  if (/[\x00-\x1f\x7f]/.test(decoded)) {
    tracker.recordEvent(
      "security",
      "UNSAFE_URL_SCHEME",
      blockId,
      sourceType,
      "Decoded link destination contains control characters; neutralized.",
    );
    return null;
  }

  // Reject protocol-relative URLs (//evil.example/path)
  if (bidiClean.startsWith("//") || decoded.startsWith("//")) {
    tracker.recordEvent(
      "security",
      "UNSAFE_URL_SCHEME",
      blockId,
      sourceType,
      "Protocol-relative link destination neutralized.",
    );
    return null;
  }

  // Check explicit scheme on BOTH raw and decoded forms
  const schemeMatch = /^([a-zA-Z][a-zA-Z0-9+.-]*:)/.exec(decoded);
  if (schemeMatch) {
    const scheme = schemeMatch[1]!.toLowerCase();
    if (!SAFE_URL_SCHEMES.has(scheme)) {
      tracker.recordEvent(
        "security",
        "UNSAFE_URL_SCHEME",
        blockId,
        sourceType,
        `Disallowed URL scheme "${scheme}" neutralized into inert text.`,
      );
      return null;
    }
    try {
      const parsed = new URL(bidiClean);
      if (!SAFE_URL_SCHEMES.has(parsed.protocol)) {
        tracker.recordEvent(
          "security",
          "UNSAFE_URL_SCHEME",
          blockId,
          sourceType,
          `Parsed URL scheme "${parsed.protocol}" disallowed; neutralized.`,
        );
        return null;
      }
    } catch {
      tracker.recordEvent(
        "security",
        "UNSAFE_URL_SCHEME",
        blockId,
        sourceType,
        "Unparseable absolute URL neutralized.",
      );
      return null;
    }
    return bidiClean
      .replace(/</g, "%3C")
      .replace(/>/g, "%3E")
      .replace(/"/g, "%22")
      .replace(/\(/g, "%28")
      .replace(/\)/g, "%29");
  }

  // Valid relative path (e.g., docs/guide.md, ./intro.md, /section/a, #anchor) without traversal
  const firstSlash = decoded.indexOf("/");
  const firstColon = decoded.indexOf(":");
  if (firstColon !== -1 && (firstSlash === -1 || firstColon < firstSlash)) {
    tracker.recordEvent(
      "security",
      "UNSAFE_URL_SCHEME",
      blockId,
      sourceType,
      "Ambiguous colon-prefixed relative link neutralized.",
    );
    return null;
  }
  if (decoded.split("/").includes("..")) {
    tracker.recordEvent(
      "security",
      "UNSAFE_URL_SCHEME",
      blockId,
      sourceType,
      "Relative path traversal link neutralized.",
    );
    return null;
  }
  return bidiClean
    .replace(/\(/g, "%28")
    .replace(/\)/g, "%29")
    .replace(/</g, "%3C")
    .replace(/>/g, "%3E");
}

function dynamicFence(code: string): string {
  const runs = code.match(/`+/g) ?? [];
  const maxRun = runs.reduce((acc, r) => Math.max(acc, r.length), 0);
  return "`".repeat(Math.max(3, maxRun + 1));
}

function escapeTableCell(text: string): string {
  return text.replace(/\|/g, "\\|").replace(/\r\n?|\n/g, " ");
}

function formatInlineCodeSpan(rawCode: string): string {
  const maxRun = (rawCode.match(/`+/g) ?? []).reduce((a, b) => Math.max(a, b.length), 0);
  const ticks = "`".repeat(maxRun + 1);
  // CommonMark §6.1: pad with single space if code starts/ends with ` or consists of spaces with surrounding spaces
  const needsPad =
    rawCode.startsWith("`") ||
    rawCode.endsWith("`") ||
    (rawCode.length > 0 && rawCode.startsWith(" ") && rawCode.endsWith(" "));
  return needsPad ? `${ticks} ${rawCode} ${ticks}` : `${ticks}${rawCode}${ticks}`;
}

interface InlineNode {
  readonly type?: string;
  readonly text?: string;
  readonly href?: string;
  readonly styles?: Record<string, unknown>;
  readonly content?: readonly InlineNode[];
}

function renderInlineContent(
  content: unknown,
  blockId: string,
  sourceType: string,
  tracker: LossTracker,
): string {
  if (typeof content === "string") {
    return sanitizeProseText(content, blockId, sourceType, tracker);
  }
  if (!Array.isArray(content)) return "";

  const out: string[] = [];
  let pendingCodeRun: string | null = null;
  const flushPendingCode = (): void => {
    if (pendingCodeRun !== null) {
      out.push(formatInlineCodeSpan(pendingCodeRun));
      pendingCodeRun = null;
    }
  };
  for (const item of content as readonly InlineNode[]) {
    if (item.type === "link" && typeof item.href === "string") {
      flushPendingCode();
      const inner = renderInlineContent(item.content ?? [], blockId, sourceType, tracker);
      const safeHref = validateLinkUrl(item.href, blockId, sourceType, tracker);
      if (safeHref !== null) {
        out.push(`[${inner}](${safeHref})`);
      } else {
        out.push(inner);
      }
      continue;
    }
    if (item.type === "text" && typeof item.text === "string") {
      const styles = item.styles ?? {};

      if (styles["underline"] === true) {
        tracker.recordEvent(
          "degraded",
          "MARK_UNDERLINE_DROPPED",
          blockId,
          sourceType,
          "Underline formatting is not representable in CommonMark/GFM.",
        );
      }
      if (typeof styles["textColor"] === "string" && styles["textColor"] !== "default") {
        tracker.recordEvent(
          "degraded",
          "STYLE_TEXT_COLOR_DROPPED",
          blockId,
          sourceType,
          `Inline textColor="${styles["textColor"]}" omitted (RGAA 1.1 color metadata preserved here).`,
        );
      }
      if (
        typeof styles["backgroundColor"] === "string" &&
        styles["backgroundColor"] !== "default"
      ) {
        tracker.recordEvent(
          "degraded",
          "STYLE_BG_COLOR_DROPPED",
          blockId,
          sourceType,
          `Inline backgroundColor="${styles["backgroundColor"]}" omitted.`,
        );
      }

      if (styles["code"] === true) {
        // CommonMark §6.1: code spans are literal, AND line endings inside code spans must be
        // normalized to single spaces so an HTML block (e.g. `<script>` after `\n` or `\r`)
        // can never interrupt the paragraph and escape the code span as raw HTML.
        // Coalesce adjacent inline code runs so backtick delimiters can never merge across runs.
        const stripped = stripBidiControls(item.text, blockId, sourceType, tracker);
        const cleanCode = stripped.replace(/\r\n?|\n/g, " ");
        if (cleanCode !== stripped) {
          tracker.recordEvent(
            "degraded",
            "INLINE_CODE_NEWLINE_NORMALIZED",
            blockId,
            sourceType,
            "Line endings inside inline code span normalized to spaces to prevent raw HTML block injection.",
          );
        }
        pendingCodeRun = pendingCodeRun === null ? cleanCode : `${pendingCodeRun}${cleanCode}`;
      } else {
        flushPendingCode();
        let rendered = sanitizeProseText(item.text, blockId, sourceType, tracker);
        if (styles["bold"] === true) rendered = `**${rendered}**`;
        if (styles["italic"] === true) rendered = `*${rendered}*`;
        if (styles["strike"] === true) rendered = `~~${rendered}~~`;
        out.push(rendered);
      }
      continue;
    }
    if (item.type !== undefined) {
      flushPendingCode();
      tracker.recordEvent(
        "degraded",
        "UNKNOWN_INLINE_TYPE",
        blockId,
        sourceType,
        `Unknown inline content type "${String(item.type)}" degraded to plain text.`,
      );
      if (typeof item.text === "string") {
        out.push(sanitizeProseText(item.text, blockId, sourceType, tracker));
      }
    }
  }
  flushPendingCode();
  // Never allow touching backticks across adjacent tokens (e.g. code span + rejected link code label).
  let joined = "";
  for (const part of out) {
    if (joined.endsWith("`") && part.startsWith("`")) {
      joined += ` ${part}`;
    } else {
      joined += part;
    }
  }
  return joined;
}

function checkBlockStyleProps(block: RawBlockNode, tracker: LossTracker): void {
  const tc = block.props["textColor"];
  const bg = block.props["backgroundColor"];
  const align = block.props["textAlignment"];
  if (typeof tc === "string" && tc !== "default") {
    tracker.recordEvent(
      "degraded",
      "BLOCK_TEXT_COLOR_DROPPED",
      block.id,
      block.type,
      `Block textColor="${tc}" omitted from Markdown.`,
    );
  }
  if (typeof bg === "string" && bg !== "default") {
    tracker.recordEvent(
      "degraded",
      "BLOCK_BG_COLOR_DROPPED",
      block.id,
      block.type,
      `Block backgroundColor="${bg}" omitted from Markdown.`,
    );
  }
  if (typeof align === "string" && align !== "left") {
    tracker.recordEvent(
      "degraded",
      "BLOCK_ALIGNMENT_DROPPED",
      block.id,
      block.type,
      `Block textAlignment="${align}" omitted from Markdown.`,
    );
  }
}

export interface EmitOutput {
  readonly markdown: string;
  readonly anchors: readonly BlockAnchor[];
  readonly attachments: readonly AttachmentManifestEntry[];
  readonly attachmentBlobs: ReadonlyMap<string, Uint8Array>;
}

interface StackFrame {
  readonly block: RawBlockNode;
  readonly depth: number;
  readonly listIndex: number;
}

/** Iteratively emit CommonMark/GFM Markdown while recording exact anchors, attachments, and losses. */
export function emitMarkdownFromBlocks(
  blocks: readonly RawBlockNode[],
  options: {
    readonly tracker: LossTracker;
    readonly maxBlockDepth: number;
    readonly maxAttachments?: number;
    readonly maxTotalAttachmentBytes?: number;
    readonly attachmentResolver?: AttachmentResolver;
  },
): EmitOutput {
  const { tracker, maxBlockDepth, attachmentResolver } = options;
  const maxAttachments = options.maxAttachments ?? DEFAULT_MAX_ATTACHMENTS;
  const maxTotalAttachmentBytes =
    options.maxTotalAttachmentBytes ?? DEFAULT_MAX_TOTAL_ATTACHMENT_BYTES;

  const lines: string[] = [];
  const anchors: BlockAnchor[] = [];
  const attachments: AttachmentManifestEntry[] = [];
  const attachmentBlobs = new Map<string, Uint8Array>();
  let totalAttachmentBytes = 0;

  const stack: StackFrame[] = [];
  for (let i = blocks.length - 1; i >= 0; i--) {
    stack.push({ block: blocks[i]!, depth: 0, listIndex: i + 1 });
  }

  const numberedByDepth = new Map<number, number>();
  let prevWasList = false;

  const ensureBlockSeparator = (isCurrentList: boolean): void => {
    if (lines.length === 0) return;
    if (isCurrentList && prevWasList) return;
    if (lines[lines.length - 1] !== "") {
      lines.push("");
    }
  };

  while (stack.length > 0) {
    const frame = stack.pop()!;
    const { block, depth } = frame;
    tracker.registerBlock(block.id);

    if (depth > maxBlockDepth) {
      tracker.recordEvent(
        "dropped",
        "MAX_BLOCK_DEPTH_EXCEEDED",
        block.id,
        block.type,
        `Block at depth ${depth} exceeds cap of ${maxBlockDepth} and was dropped.`,
      );
      // Iteratively record any remaining nested children as dropped too so no block IDs vanish silently.
      const dropStack: RawBlockNode[] = [...(block.children ?? [])];
      let droppedGuard = 0;
      while (dropStack.length > 0 && droppedGuard < 10_000) {
        const child = dropStack.pop()!;
        droppedGuard += 1;
        tracker.registerBlock(child.id);
        tracker.recordEvent(
          "dropped",
          "MAX_BLOCK_DEPTH_EXCEEDED",
          child.id,
          child.type,
          `Descendant of block exceeding max depth (${maxBlockDepth}) was dropped.`,
        );
        if (child.children) {
          for (const grandChild of child.children) {
            dropStack.push(grandChild);
          }
        }
      }
      if (dropStack.length > 0) {
        tracker.recordEvent(
          "dropped",
          "MAX_BLOCK_DEPTH_OVERFLOW",
          block.id,
          block.type,
          `At least ${dropStack.length} additional nested descendant subtrees exceeded the 10,000-node drop enumeration cap.`,
        );
      }
      continue;
    }

    checkBlockStyleProps(block, tracker);

    if (block.type !== "numberedListItem") {
      numberedByDepth.delete(depth);
    }

    const isList =
      block.type === "bulletListItem" ||
      block.type === "numberedListItem" ||
      block.type === "checkListItem";

    ensureBlockSeparator(isList);
    const startLine = lines.length + 1;

    const clampedIndentDepth = Math.min(depth, 5);
    if (isList && depth > 5) {
      tracker.recordEvent(
        "degraded",
        "LIST_DEPTH_FLATTENED",
        block.id,
        block.type,
        `List nesting depth ${depth + 1} flattened to level 6.`,
      );
    }
    const indent = "   ".repeat(clampedIndentDepth);

    if (block.type === "heading") {
      const rawLevel = typeof block.props["level"] === "number" ? block.props["level"] : 1;
      const level = Math.min(6, Math.max(1, Math.trunc(rawLevel)));
      const text = renderInlineContent(block.content, block.id, block.type, tracker).replace(
        /\r\n?|\n/g,
        " ",
      );
      lines.push(`${"#".repeat(level)} ${text}`);
    } else if (block.type === "paragraph") {
      const text = renderInlineContent(block.content, block.id, block.type, tracker).replace(
        /\r\n?|\n/g,
        "\n",
      );
      if (depth > 0) {
        tracker.recordEvent(
          "degraded",
          "BLOCK_CHILDREN_FLATTENED",
          block.id,
          block.type,
          "Nested non-list child paragraph flattened in Markdown.",
        );
      }
      const splitLines = text.split("\n").map(escapeParagraphLineStart);
      for (let li = 0; li < splitLines.length; li++) {
        lines.push(li < splitLines.length - 1 ? `${splitLines[li]}\\` : splitLines[li]!);
      }
    } else if (block.type === "quote") {
      const text = renderInlineContent(block.content, block.id, block.type, tracker).replace(
        /\r\n?|\n/g,
        "\n",
      );
      for (const qLine of text.split("\n")) {
        lines.push(`> ${qLine}`);
      }
    } else if (block.type === "divider") {
      lines.push("---");
    } else if (block.type === "bulletListItem") {
      const text = renderInlineContent(block.content, block.id, block.type, tracker).replace(
        /\r\n?|\n/g,
        "\n",
      );
      const parts = text.split("\n");
      lines.push(`${indent}- ${parts[0]}`);
      for (let li = 1; li < parts.length; li++) {
        lines.push(`${indent}  ${parts[li]}`);
      }
    } else if (block.type === "numberedListItem") {
      const nextNum = (numberedByDepth.get(depth) ?? 0) + 1;
      numberedByDepth.set(depth, nextNum);
      const text = renderInlineContent(block.content, block.id, block.type, tracker).replace(
        /\r\n?|\n/g,
        "\n",
      );
      const parts = text.split("\n");
      lines.push(`${indent}${nextNum}. ${parts[0]}`);
      for (let li = 1; li < parts.length; li++) {
        lines.push(`${indent}   ${parts[li]}`);
      }
    } else if (block.type === "checkListItem") {
      const checked = block.props["checked"] === true ? "x" : " ";
      const text = renderInlineContent(block.content, block.id, block.type, tracker).replace(
        /\r\n?|\n/g,
        "\n",
      );
      const parts = text.split("\n");
      lines.push(`${indent}- [${checked}] ${parts[0]}`);
      for (let li = 1; li < parts.length; li++) {
        lines.push(`${indent}  ${parts[li]}`);
      }
    } else if (block.type === "codeBlock") {
      const rawLang = typeof block.props["language"] === "string" ? block.props["language"] : "";
      const cleanLang = stripBidiControls(rawLang, block.id, block.type, tracker).trim();
      let lang = "";
      if (cleanLang) {
        if (SAFE_LANG_RE.test(cleanLang)) {
          lang = cleanLang;
        } else {
          tracker.recordEvent(
            "security",
            "CODE_LANGUAGE_SANITIZED",
            block.id,
            block.type,
            "Unsafe code block info string omitted to prevent fence injection.",
          );
        }
      }
      const rawText = Array.isArray(block.content)
        ? (block.content as readonly InlineNode[]).map((n) => n.text ?? "").join("")
        : "";
      const cleaned = stripBidiControls(rawText, block.id, block.type, tracker);
      const fence = dynamicFence(cleaned);
      lines.push(`${fence}${lang}`);
      lines.push(...cleaned.split(/\r?\n/));
      lines.push(fence);
    } else if (block.type === "table") {
      const tc = block.content as {
        readonly rows?: readonly { readonly cells?: readonly unknown[] }[];
      };
      const rows = tc?.rows ?? [];
      if (rows.length > 0) {
        const renderedRows = rows.map((row) =>
          (row.cells ?? []).map((cell) =>
            escapeTableCell(renderInlineContent(cell, block.id, block.type, tracker)),
          ),
        );
        const colCount = Math.max(1, ...renderedRows.map((r) => r.length));
        const padRow = (r: string[]) => [...r, ...Array(Math.max(0, colCount - r.length)).fill("")];
        const header = padRow(renderedRows[0]!);
        lines.push(`| ${header.join(" | ")} |`);
        lines.push(`| ${Array(colCount).fill("---").join(" | ")} |`);
        for (let rIdx = 1; rIdx < renderedRows.length; rIdx++) {
          lines.push(`| ${padRow(renderedRows[rIdx]!).join(" | ")} |`);
        }
      }
    } else if (
      block.type === "image" ||
      block.type === "file" ||
      block.type === "audio" ||
      block.type === "video"
    ) {
      const url = typeof block.props["url"] === "string" ? block.props["url"] : "";
      const caption =
        typeof block.props["caption"] === "string"
          ? sanitizeLabelText(block.props["caption"], block.id, block.type, tracker)
          : "";
      const name =
        typeof block.props["name"] === "string" && block.props["name"]
          ? sanitizeLabelText(block.props["name"], block.id, block.type, tracker)
          : caption || sanitizeLabelText(block.id, block.id, block.type, tracker);

      let decodedUrl = url;
      try {
        decodedUrl = decodeURIComponent(url);
      } catch {
        // Inspect raw url if percent-encoding malformed
      }

      const hasTraversal =
        decodedUrl.includes("..") || decodedUrl.includes("\\") || url.includes("..");
      if (hasTraversal) {
        tracker.recordEvent(
          "security",
          "ATTACHMENT_TRAVERSAL_SANITIZED",
          block.id,
          block.type,
          "Path traversal attachment reference blocked before resolver invocation.",
        );
        lines.push(`[Blocked ${block.type}: ${name}]`);
      } else {
        const resolved = attachmentResolver ? attachmentResolver(url) : null;
        if (resolved !== null) {
          if (
            attachments.length >= maxAttachments ||
            totalAttachmentBytes + resolved.bytes.byteLength > maxTotalAttachmentBytes
          ) {
            tracker.recordEvent(
              "dropped",
              "ATTACHMENT_LIMIT_EXCEEDED",
              block.id,
              block.type,
              "Attachment omitted because export attachment count or byte budget was exceeded.",
            );
            lines.push(`[Omitted ${block.type}: ${name}]`);
          } else {
            const digest = sha256Hex(resolved.bytes);
            const ext = selectAllowedExt(resolved.originalName, resolved.mediaType);
            const relPath = `attachments/${digest}.${ext}`;
            attachmentBlobs.set(relPath, resolved.bytes);
            totalAttachmentBytes += resolved.bytes.byteLength;
            attachments.push({
              id: resolved.id,
              original_name: resolved.originalName,
              media_type: resolved.mediaType,
              relative_path: relPath,
              sha256: digest,
              byte_length: resolved.bytes.byteLength,
            });
            if (block.type === "image") {
              lines.push(`![${caption || name}](${relPath})`);
            } else {
              lines.push(`[${name}](${relPath})`);
            }
            if (block.props["previewWidth"] !== undefined) {
              tracker.recordEvent(
                "degraded",
                "MEDIA_LAYOUT_DROPPED",
                block.id,
                block.type,
                "Media width/layout attribute omitted in Markdown.",
              );
            }
          }
        } else {
          // Never emit remote image URLs in Markdown (prevents offline IP/tracking pixel leaks).
          tracker.recordEvent(
            "degraded",
            "ATTACHMENT_BYTES_UNAVAILABLE",
            block.id,
            block.type,
            `Attachment bytes for "${url}" were not resolved locally; remote URL omitted.`,
          );
          lines.push(`[Unresolved ${block.type}: ${name}]`);
        }
      }
    } else {
      const fallbackText = renderInlineContent(block.content, block.id, block.type, tracker);
      if (fallbackText) {
        tracker.recordEvent(
          "degraded",
          "UNKNOWN_BLOCK_TYPE",
          block.id,
          block.type,
          `Unknown block type "${block.type}" degraded to plain text.`,
        );
        lines.push(fallbackText);
      } else {
        tracker.recordEvent(
          "dropped",
          "UNKNOWN_BLOCK_TYPE",
          block.id,
          block.type,
          `Opaque unknown block type "${block.type}" dropped.`,
        );
      }
    }

    if (lines.length >= startLine) {
      anchors.push({
        block_id: block.id,
        source_type: block.type,
        markdown_line_start: startLine,
        markdown_line_end: lines.length,
      });
    }
    prevWasList = isList;

    if (block.children && block.children.length > 0) {
      if (!isList) {
        tracker.recordEvent(
          "degraded",
          "BLOCK_CHILDREN_FLATTENED",
          block.id,
          block.type,
          `Non-list block "${block.type}" has ${block.children.length} nested child block(s).`,
        );
      }
      for (let i = block.children.length - 1; i >= 0; i--) {
        stack.push({ block: block.children[i]!, depth: depth + 1, listIndex: i + 1 });
      }
    }
  }

  // No global newline collapsing! Exact lines preserved (including blank lines inside code fences)
  // so anchors.json line ranges match document.md 1-for-1.
  const markdown = lines.length > 0 ? `${lines.join("\n")}\n` : "\n";
  return { markdown, anchors, attachments, attachmentBlobs };
}
