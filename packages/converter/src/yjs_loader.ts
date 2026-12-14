/** Headless BlockNote 0.22.0 + y-prosemirror Yjs state loader with phased resource limits. */

import { BlockNoteEditor, nodeToBlock } from "@blocknote/core";
import * as decoding from "lib0/decoding";
import { yXmlFragmentToProseMirrorRootNode } from "y-prosemirror";
import * as Y from "yjs";

export const PINNED_BLOCKNOTE_VERSION = "@blocknote/core@0.22.0";
export const DEFAULT_MAX_INPUT_BYTES = 16 * 1024 * 1024;
export const DEFAULT_MAX_YJS_STRUCTS = 200_000;

export class YjsLoadError extends Error {
  constructor(
    public readonly code:
      | "INPUT_SIZE_EXCEEDED"
      | "YJS_STRUCT_LIMIT_EXCEEDED"
      | "INVALID_YJS_UPDATE"
      | "INCOMPLETE_YJS_STATE"
      | "FRAGMENT_NOT_FOUND",
    message: string,
  ) {
    super(`${code}: ${message}`);
    this.name = "YjsLoadError";
  }
}

export interface RawBlockNode {
  readonly id: string;
  readonly type: string;
  readonly props: Record<string, unknown>;
  readonly content: unknown;
  readonly children: readonly RawBlockNode[];
}

export interface LoadedYjsDocument {
  readonly blocks: readonly RawBlockNode[];
  readonly fragmentName: string;
  readonly yjsEncodingVersion: 1 | 2;
}

let cachedEditor: BlockNoteEditor | null = null;

export function getHeadlessBlockNoteEditor(): BlockNoteEditor {
  if (cachedEditor === null) {
    cachedEditor = BlockNoteEditor.create({ _headless: true });
  }
  return cachedEditor;
}

function precheckYjsV1StructBudget(updateBytes: Uint8Array, maxYjsStructs: number): void {
  try {
    const dec = decoding.createDecoder(updateBytes);
    const numOfStateUpdates = decoding.readVarUint(dec);
    if (numOfStateUpdates > maxYjsStructs) {
      throw new YjsLoadError(
        "YJS_STRUCT_LIMIT_EXCEEDED",
        `Yjs V1 header declares ${numOfStateUpdates} client updates, exceeding bound of ${maxYjsStructs}.`,
      );
    }
    if (numOfStateUpdates > 0) {
      const firstStructs = decoding.readVarUint(dec);
      if (firstStructs > maxYjsStructs) {
        throw new YjsLoadError(
          "YJS_STRUCT_LIMIT_EXCEEDED",
          `Yjs V1 header declares ${firstStructs} structs for first client, exceeding bound of ${maxYjsStructs}.`,
        );
      }
    }

    class BoundedUpdateDecoderV1 extends Y.UpdateDecoderV1 {
      private seenStructs = 0;
      private seenClients = 0;

      override readClient(): number {
        this.seenClients += 1;
        if (this.seenClients > maxYjsStructs) {
          throw new YjsLoadError(
            "YJS_STRUCT_LIMIT_EXCEEDED",
            `Yjs V1 update exceeded client bound of ${maxYjsStructs}.`,
          );
        }
        return super.readClient();
      }

      override readInfo(): number {
        this.seenStructs += 1;
        if (this.seenStructs > maxYjsStructs) {
          throw new YjsLoadError(
            "YJS_STRUCT_LIMIT_EXCEEDED",
            `Yjs V1 update exceeded aggregate struct bound of ${maxYjsStructs}.`,
          );
        }
        return super.readInfo();
      }
    }

    Y.parseUpdateMetaV2(updateBytes, BoundedUpdateDecoderV1);
  } catch (err) {
    if (err instanceof YjsLoadError) throw err;
    throw new YjsLoadError(
      "INVALID_YJS_UPDATE",
      `Malformed Yjs v1 update header: ${String(err)}`,
    );
  }
}

/**
 * Pre-validate a Yjs V2 update across ALL client groups before `Y.applyUpdateV2` runs so a
 * compact RLE bomb on any client cannot trigger an uncatchable V8 OOM in `new Array(numberOfStructs)`.
 */
function precheckYjsV2StructBudget(updateBytes: Uint8Array, maxYjsStructs: number): void {
  try {
    const dec = decoding.createDecoder(updateBytes);
    decoding.readVarUint(dec); // feature flag
    // Skip the 9 column buffers of UpdateDecoderV2
    for (let col = 0; col < 9; col++) {
      decoding.readVarUint8Array(dec);
    }
    const numOfStateUpdates = decoding.readVarUint(dec);
    if (numOfStateUpdates > maxYjsStructs) {
      throw new YjsLoadError(
        "YJS_STRUCT_LIMIT_EXCEEDED",
        `Yjs V2 header declares ${numOfStateUpdates} client updates, exceeding bound of ${maxYjsStructs}.`,
      );
    }
    if (numOfStateUpdates > 0) {
      const firstStructs = decoding.readVarUint(dec);
      if (firstStructs > maxYjsStructs) {
        throw new YjsLoadError(
          "YJS_STRUCT_LIMIT_EXCEEDED",
          `Yjs V2 header declares ${firstStructs} structs for first client, exceeding bound of ${maxYjsStructs}.`,
        );
      }
    }

    // Stream ALL client groups via Yjs's LazyStructReader (no `new Array(numberOfStructs)` allocation)
    // and abort immediately if total structs across all clients exceed maxYjsStructs.
    class BoundedUpdateDecoderV2 extends Y.UpdateDecoderV2 {
      private seenStructs = 0;
      private seenClients = 0;

      override readClient(): number {
        this.seenClients += 1;
        if (this.seenClients > maxYjsStructs) {
          throw new YjsLoadError(
            "YJS_STRUCT_LIMIT_EXCEEDED",
            `Yjs V2 update exceeded client bound of ${maxYjsStructs}.`,
          );
        }
        return super.readClient();
      }

      override readInfo(): number {
        this.seenStructs += 1;
        if (this.seenStructs > maxYjsStructs) {
          throw new YjsLoadError(
            "YJS_STRUCT_LIMIT_EXCEEDED",
            `Yjs V2 update exceeded aggregate struct bound of ${maxYjsStructs}.`,
          );
        }
        return super.readInfo();
      }
    }

    Y.parseUpdateMetaV2(updateBytes, BoundedUpdateDecoderV2);
  } catch (err) {
    if (err instanceof YjsLoadError) throw err;
    throw new YjsLoadError(
      "INVALID_YJS_UPDATE",
      `Malformed Yjs v2 update header: ${String(err)}`,
    );
  }
}

/** Decode Yjs bytes with phased byte/struct caps and project via pinned BlockNote schema. */
export function loadBlockNoteFromYjs(
  updateBytes: Uint8Array,
  options?: {
    readonly fragmentName?: string;
    readonly yjsEncodingVersion?: 1 | 2;
    readonly maxInputBytes?: number;
    readonly maxYjsStructs?: number;
  },
): LoadedYjsDocument {
  const fragmentName = options?.fragmentName ?? "prosemirror";
  const encodingVersion = options?.yjsEncodingVersion ?? 1;
  const maxInputBytes = options?.maxInputBytes ?? DEFAULT_MAX_INPUT_BYTES;
  const maxYjsStructs = options?.maxYjsStructs ?? DEFAULT_MAX_YJS_STRUCTS;

  if (updateBytes.byteLength > maxInputBytes) {
    throw new YjsLoadError(
      "INPUT_SIZE_EXCEEDED",
      `Yjs update (${updateBytes.byteLength} bytes) exceeds limit of ${maxInputBytes} bytes.`,
    );
  }

  if (encodingVersion === 2) {
    precheckYjsV2StructBudget(updateBytes, maxYjsStructs);
  } else {
    precheckYjsV1StructBudget(updateBytes, maxYjsStructs);
  }

  const ydoc = new Y.Doc();
  try {
    if (encodingVersion === 2) {
      Y.applyUpdateV2(ydoc, updateBytes);
    } else {
      Y.applyUpdate(ydoc, updateBytes);
    }
  } catch (err) {
    throw new YjsLoadError(
      "INVALID_YJS_UPDATE",
      `Failed to decode Yjs v${encodingVersion} update: ${String(err)}`,
    );
  }

  // Enforce Yjs struct count cap & detect incomplete incremental updates with missing deps.
  let totalStructs = 0;
  for (const structs of ydoc.store.clients.values()) {
    totalStructs += structs.length;
    if (totalStructs > maxYjsStructs) {
      throw new YjsLoadError(
        "YJS_STRUCT_LIMIT_EXCEEDED",
        `Decoded Yjs struct count exceeds bound of ${maxYjsStructs}.`,
      );
    }
  }
  const hasMissingStructs =
    ydoc.store.pendingStructs !== null && ydoc.store.pendingStructs.missing.size > 0;
  const hasPendingDeletes =
    ydoc.store.pendingDs !== null && ydoc.store.pendingDs.length > 0;
  if (hasMissingStructs || hasPendingDeletes) {
    throw new YjsLoadError(
      "INCOMPLETE_YJS_STATE",
      "Incremental Yjs update is missing prerequisite state vector or delete-set dependencies.",
    );
  }

  if (!ydoc.share.has(fragmentName)) {
    throw new YjsLoadError(
      "FRAGMENT_NOT_FOUND",
      `Yjs document does not contain declared XmlFragment "${fragmentName}".`,
    );
  }

  const fragment = ydoc.getXmlFragment(fragmentName);
  if (fragment.length === 0) {
    return { blocks: [], fragmentName, yjsEncodingVersion: encodingVersion };
  }

  // Linear iterative pre-scan of Y.XmlFragment nesting depth before recursive ProseMirror
  // projection so deeply nested documents cannot trigger a JS stack overflow, and preserve
  // custom/unknown block nodes that BlockNote's default schema would otherwise strip silently.
  const editor = getHeadlessBlockNoteEditor();
  const knownPmNodes = new Set(Object.keys(editor.pmSchema.nodes));
  const unknownBlocks: RawBlockNode[] = [];

  const MAX_XML_DEPTH = 256;
  const depthStack: Array<{ readonly node: Y.XmlFragment | Y.XmlElement; readonly depth: number }> = [
    { node: fragment, depth: 0 },
  ];
  let visitedXmlNodes = 0;
  while (depthStack.length > 0) {
    const cur = depthStack.pop()!;
    visitedXmlNodes += 1;
    if (cur.depth > MAX_XML_DEPTH || visitedXmlNodes > maxYjsStructs) {
      throw new YjsLoadError(
        "YJS_STRUCT_LIMIT_EXCEEDED",
        `Yjs XmlFragment nesting depth (${cur.depth}) or node count exceeds safety cap.`,
      );
    }
    const children = cur.node.toArray();
    for (let i = 0; i < children.length; i++) {
      const child = children[i];
      if (child instanceof Y.XmlElement) {
        // Assign deterministic fallback ID if a blockContainer lacks an id attribute
        if (child.nodeName === "blockContainer" && !child.getAttribute("id")) {
          child.setAttribute("id", `anon-${visitedXmlNodes}-${i}`);
        }
        if (
          cur.node instanceof Y.XmlElement &&
          cur.node.nodeName === "blockContainer" &&
          !knownPmNodes.has(child.nodeName)
        ) {
          const parentId = String(cur.node.getAttribute("id") ?? `anon-unknown-${visitedXmlNodes}-${i}`);
          const plainText = child.toString().replace(/<[^>]+>/g, "").trim();
          unknownBlocks.push({
            id: parentId,
            type: child.nodeName,
            props: {},
            content: plainText ? [{ type: "text", text: plainText, styles: {} }] : [],
            children: [],
          });
        }
        depthStack.push({ node: child, depth: cur.depth + 1 });
      }
    }
  }

  const pmDoc = yXmlFragmentToProseMirrorRootNode(fragment, editor.pmSchema);
  const blocks: RawBlockNode[] = [];

  if (pmDoc.firstChild) {
    pmDoc.firstChild.forEach((childNode) => {
      const converted = nodeToBlock(
        childNode,
        editor.schema.blockSchema,
        editor.schema.inlineContentSchema,
        editor.schema.styleSchema,
      );
      blocks.push(converted as unknown as RawBlockNode);
    });
  }
  for (const unknownBlock of unknownBlocks) {
    blocks.push(unknownBlock);
  }

  return { blocks, fragmentName, yjsEncodingVersion: encodingVersion };
}
