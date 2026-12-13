/** Block-level loss tracker with strict per-block deduplication and integer basis-point math. */

import type { LossEvent, LossReport, LossSeverity } from "./types.js";

type BlockStatus = "lossless" | "degraded" | "dropped";

const STATUS_RANK: Record<BlockStatus, number> = {
  lossless: 0,
  degraded: 1,
  dropped: 2,
};

export class LossTracker {
  private readonly blockStatus = new Map<string, BlockStatus>();
  private readonly events: LossEvent[] = [];
  private preservedThreads = 0;
  private orphanAnchors = 0;

  registerBlock(blockId: string): void {
    if (!this.blockStatus.has(blockId)) {
      this.blockStatus.set(blockId, "lossless");
    }
  }

  recordEvent(
    severity: LossSeverity,
    code: string,
    blockId: string,
    sourceType: string,
    detail: string,
  ): void {
    this.events.push({
      severity,
      code,
      block_id: blockId,
      source_type: sourceType,
      detail,
    });
    if (severity === "degraded" || severity === "security") {
      this.upgradeBlockStatus(blockId, "degraded");
    } else if (severity === "dropped") {
      this.upgradeBlockStatus(blockId, "dropped");
    }
  }

  recordPreservedThread(): void {
    this.preservedThreads += 1;
  }

  recordOrphanAnchor(blockId: string, threadId: string): void {
    this.orphanAnchors += 1;
    this.events.push({
      severity: "sidecar",
      code: "ORPHAN_COMMENT_ANCHOR",
      block_id: blockId,
      source_type: "comment",
      detail: `Inline comment anchor references unavailable thread ${threadId}.`,
    });
  }

  private upgradeBlockStatus(blockId: string, next: BlockStatus): void {
    const current = this.blockStatus.get(blockId) ?? "lossless";
    if (STATUS_RANK[next] > STATUS_RANK[current]) {
      this.blockStatus.set(blockId, next);
    }
  }

  buildReport(): LossReport {
    let lossless = 0;
    let degraded = 0;
    let dropped = 0;
    for (const status of this.blockStatus.values()) {
      if (status === "lossless") lossless += 1;
      else if (status === "degraded") degraded += 1;
      else dropped += 1;
    }
    const total = this.blockStatus.size;
    // Exact integer half-up rounding to basis points (0..10000).
    const bps = total === 0 ? 10000 : Math.floor((lossless * 10000 * 2 + total) / (2 * total));
    const whole = Math.floor(bps / 10000);
    const frac = String(bps % 10000).padStart(4, "0");

    return {
      schema: "wc.doc.loss-report.v0.1",
      summary: {
        total_blocks: total,
        lossless_blocks: lossless,
        degraded_blocks: degraded,
        dropped_blocks: dropped,
        fidelity_bps: bps,
        fidelity_ratio: `${whole}.${frac}`,
      },
      sidecar_summary: {
        preserved_threads: this.preservedThreads,
        orphan_anchors: this.orphanAnchors,
      },
      events: [...this.events],
    };
  }
}
