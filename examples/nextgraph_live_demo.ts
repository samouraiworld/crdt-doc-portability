/**
 * End-to-end NextGraph SDK round-trip demonstrator for corpus/v1 documents.
 *
 * Modes:
 *   - Default (offline protocol harness): uses InMemoryNextGraphSdk matching the exact
 *     `nextgraph` / `@ng-org/web` App Protocol signatures (`doc_create`, `discrete_update`,
 *     `update_header`, `sparql_update`, `doc_subscribe`, `fetch_header`).
 *   - Live NextGraph daemon mode: set NG_LIVE_SDK=1, NG_WALLET_NAME, and NG_USER_ID
 *     with the optional `nextgraph` npm package installed to mount directly into a live
 *     local-first NextGraph store.
 */

import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";

import {
  InMemoryNextGraphSdk,
  exportNextGraphDocToInterchange,
  exportYjsToNextGraphBridge,
  mountBridgeToNextGraphSession,
  type NextGraphSdkClient,
} from "../packages/converter/src/index.js";

const REPO_ROOT = resolve(import.meta.dirname, "..");
const SCENARIO = process.argv[2] ?? "01-basic-structured";

async function resolveSdk(): Promise<{
  readonly mode: "live" | "in-memory-harness";
  readonly sdk: NextGraphSdkClient;
  readonly sessionId: unknown;
}> {
  if (process.env["NG_LIVE_SDK"] === "1") {
    const walletName = process.env["NG_WALLET_NAME"];
    const userId = process.env["NG_USER_ID"];
    if (!walletName || !userId) {
      throw new Error("NG_LIVE_SDK=1 requires NG_WALLET_NAME and NG_USER_ID.");
    }
    const modName = "nextgraph";
    const ng = (await import(modName)) as NextGraphSdkClient & {
      session_start(wallet: string, user: string): Promise<unknown>;
    };
    const sessionId = await ng.session_start(walletName, userId);
    return { mode: "live", sdk: ng, sessionId };
  }
  return {
    mode: "in-memory-harness",
    sdk: new InMemoryNextGraphSdk(),
    sessionId: "local-demo-session",
  };
}

async function main(): Promise<void> {
  const scenarioDir = join(REPO_ROOT, "corpus", "v1", SCENARIO);
  const yjsBytes = readFileSync(join(scenarioDir, "input.yjs"));
  const expectedManifest = JSON.parse(
    readFileSync(join(scenarioDir, "expected.wcdoc", "manifest.json"), "utf-8"),
  ) as {
    readonly document_id: string;
    readonly title: string;
    readonly exported_at_utc: string | null;
  };

  const bridgeBundle = exportYjsToNextGraphBridge(yjsBytes, {
    documentId: expectedManifest.document_id,
    title: expectedManifest.title,
    exportedAtUtc: expectedManifest.exported_at_utc,
  });

  const { mode, sdk, sessionId } = await resolveSdk();
  const mounted = await mountBridgeToNextGraphSession(sdk, sessionId, bridgeBundle, {
    crdt: "YXml",
  });

  const readback = await exportNextGraphDocToInterchange(sdk, sessionId, mounted.docNuri, {
    documentId: expectedManifest.document_id,
    exportedAtUtc: expectedManifest.exported_at_utc,
    expectedStateSha256: mounted.stateSha256,
    crdt: "YXml",
  });

  const byteIdentical = Buffer.from(readback.yjsStateBytes).equals(yjsBytes);
  if (!byteIdentical) {
    throw new Error("Round-trip Yjs binary state mismatch!");
  }

  console.log(
    JSON.stringify(
      {
        mode,
        scenario: SCENARIO,
        doc_nuri: mounted.docNuri,
        crdt: mounted.crdt,
        yjs_byte_identical: byteIdentical,
        state_sha256: mounted.stateSha256,
        rdf_triple_count: mounted.tripleCount,
        reconstructed_markdown_bytes: Buffer.byteLength(readback.conversion.markdown, "utf-8"),
      },
      null,
      2,
    ),
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
