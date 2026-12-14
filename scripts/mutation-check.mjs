#!/usr/bin/env node
/**
 * Deterministic security mutation verification gate for crdt-doc-portability.
 *
 * Copies source + tests into an isolated temporary workspace (never mutating the working
 * tree), verifies that the clean baseline passes (exit 0), then applies 6 targeted security
 * mutations and asserts each mutant causes a genuine Vitest assertion failure (exit 1 with
 * at least one failed test in JSON output — syntax/import/harness errors fail the gate).
 */

import { spawnSync } from "node:child_process";
import {
  cpSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const VITEST_BIN = join(ROOT, "node_modules", ".bin", "vitest");

const MUTANTS = [
  {
    name: "html_entity_url_bypass",
    relPath: "packages/converter/src/markdown_emitter.ts",
    original:
      "if (/&(?:#[0-9]+|#[xX][0-9a-fA-F]+|[a-zA-Z][a-zA-Z0-9]+);/.test(bidiClean)) {",
    mutated:
      "if (false && /&(?:#[0-9]+|#[xX][0-9a-fA-F]+|[a-zA-Z][a-zA-Z0-9]+);/.test(bidiClean)) {",
    targetTests: ["tests/security.test.ts", "tests/properties.test.ts"],
  },
  {
    name: "bidi_control_strip_bypass",
    relPath: "packages/converter/src/markdown_emitter.ts",
    original: "if (!BIDI_AND_ZW_RE.test(raw)) return raw;",
    mutated: "if (true || !BIDI_AND_ZW_RE.test(raw)) return raw;",
    targetTests: ["tests/security.test.ts"],
  },
  {
    name: "rdf_bidi_u061c_escape_bypass",
    relPath: "packages/converter/src/nextgraph_bridge.ts",
    original: "code === 0x061c ||",
    mutated: "false ||",
    targetTests: ["tests/nextgraph_bridge.test.ts", "tests/properties.test.ts"],
  },
  {
    name: "rdf_lone_surrogate_bypass",
    relPath: "packages/converter/src/nextgraph_bridge.ts",
    original: "if (code >= 0xdc00 && code <= 0xdfff) {",
    mutated: "if (false && code >= 0xdc00 && code <= 0xdfff) {",
    targetTests: ["tests/nextgraph_bridge.test.ts", "tests/properties.test.ts"],
  },
  {
    name: "bridge_symlink_guard_bypass",
    relPath: "packages/converter/src/nextgraph_bridge.ts",
    original: "if (!preStat.isFile() || preStat.isSymbolicLink()) {",
    mutated: "if (false && (!preStat.isFile() || preStat.isSymbolicLink())) {",
    targetTests: ["tests/nextgraph_bridge.test.ts"],
  },
  {
    name: "bridge_yjs_sha256_tamper_bypass",
    relPath: "packages/converter/src/nextgraph_bridge.ts",
    original: "actualYjsSha !== envelope.crdt.state_sha256 ||",
    mutated: "false && actualYjsSha !== envelope.crdt.state_sha256 ||",
    targetTests: ["tests/nextgraph_bridge.test.ts", "tests/properties.test.ts"],
  },
  {
    name: "inline_code_newline_html_bypass",
    relPath: "packages/converter/src/markdown_emitter.ts",
    original: 'const cleanCode = stripped.replace(/\\r\\n?|\\n/g, " ");',
    mutated: "const cleanCode = stripped;",
    targetTests: ["tests/security.test.ts"],
  },
  {
    name: "yjs_v2_precheck_bomb_bypass",
    relPath: "packages/converter/src/yjs_loader.ts",
    original: "Y.parseUpdateMetaV2(updateBytes, BoundedUpdateDecoderV2);",
    mutated: "/* bypassed */ void BoundedUpdateDecoderV2;",
    targetTests: ["tests/security.test.ts"],
  },
  {
    name: "gdpr_pseudonym_salt_bypass",
    relPath: "packages/converter/src/bundle_writer.ts",
    original: 'if (typeof salt !== "string" || salt.length < MIN_PSEUDONYM_SALT_LENGTH) {',
    mutated: 'if (false && (typeof salt !== "string" || salt.length < MIN_PSEUDONYM_SALT_LENGTH)) {',
    targetTests: ["tests/security.test.ts"],
  },
  {
    name: "bundle_symlink_attachments_bypass",
    relPath: "packages/converter/src/bundle_writer.ts",
    original: "if (!attDirStat.isDirectory() || attDirStat.isSymbolicLink()) {",
    mutated: "if (false && (!attDirStat.isDirectory() || attDirStat.isSymbolicLink())) {",
    targetTests: ["tests/security.test.ts"],
  },
  {
    name: "sdk_sparql_unicode_escape_bypass",
    relPath: "packages/converter/src/nextgraph_sdk_adapter.ts",
    original: "if (!STRICT_NTRIPLE_LINE_RE.test(line) || hasDangerousSparqlUnicodeEscape(line)) {",
    mutated: "if (!STRICT_NTRIPLE_LINE_RE.test(line)) {",
    targetTests: ["tests/nextgraph_sdk_adapter.test.ts"],
  },
  {
    name: "sdk_canonical_rdf_derivation_bypass",
    relPath: "packages/converter/src/nextgraph_sdk_adapter.ts",
    original: "importNextGraphBridgeToInterchange(frozenBundle);",
    mutated: "/* bypassed */ void frozenBundle;",
    targetTests: ["tests/nextgraph_sdk_adapter.test.ts"],
  },
];

function createIsolatedWorkspace() {
  const tmp = mkdtempSync(join(tmpdir(), "wcdoc-mutant-"));
  for (const entry of ["packages", "tests", "corpus", "schemas", "package.json", "tsconfig.json"]) {
    cpSync(join(ROOT, entry), join(tmp, entry), { recursive: true });
  }
  symlinkSync(join(ROOT, "node_modules"), join(tmp, "node_modules"), "dir");
  return tmp;
}

function runVitest(cwd, testFiles) {
  const reportPath = join(cwd, "vitest-report.json");
  const proc = spawnSync(
    VITEST_BIN,
    ["run", "--reporter=json", `--outputFile=${reportPath}`, ...testFiles],
    {
      cwd,
      encoding: "utf-8",
    },
  );
  let report = null;
  try {
    report = JSON.parse(readFileSync(reportPath, "utf-8"));
  } catch {
    report = null;
  }
  return { status: proc.status, stdout: proc.stdout, stderr: proc.stderr, report };
}

function verifyBaseline() {
  const allTests = [...new Set(MUTANTS.flatMap((m) => m.targetTests))].sort();
  const tmp = createIsolatedWorkspace();
  try {
    const res = runVitest(tmp, allTests);
    if (res.status !== 0 || !res.report || res.report.numFailedTests !== 0) {
      throw new Error(
        `Clean isolated baseline failed (exit=${res.status}): ${res.stderr || res.stdout}`,
      );
    }
    console.log(
      `[BASELINE] Clean isolated workspace verified (${res.report.numPassedTests} tests PASS).`,
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}

function runMutant(mutant) {
  const tmp = createIsolatedWorkspace();
  try {
    const target = join(tmp, mutant.relPath);
    const content = readFileSync(target, "utf-8");
    const parts = content.split(mutant.original);
    if (parts.length !== 2) {
      return {
        status: "ERROR",
        detail: `expected 1 occurrence in ${mutant.relPath}, found ${parts.length - 1}`,
      };
    }
    const mutatedContent = parts.join(mutant.mutated);
    // Also neutralize O_NOFOLLOW when testing bridge_symlink_guard_bypass so symlink test
    // genuinely proves end-to-end symlink detection in readRegularFileUtf8Bounded.
    const finalContent =
      mutant.name === "bridge_symlink_guard_bypass"
        ? mutatedContent.replace("(fsConstants.O_NOFOLLOW ?? 0) |", "0 |")
        : mutatedContent;
    writeFileSync(target, finalContent, "utf-8");

    const res = runVitest(tmp, mutant.targetTests);
    if (res.status === 0) {
      return { status: "SURVIVED", detail: "tests passed despite mutation" };
    }
    if (res.status !== 1 || !res.report || !Array.isArray(res.report.testResults)) {
      return {
        status: "ERROR",
        detail: `unexpected vitest exit ${res.status} without structured JSON report`,
      };
    }
    // Reject any suite-level crash (import/syntax/collection error leaves assertionResults empty
    // or raises non-assertion runtime errors).
    const suites = res.report.testResults;
    const hasSuiteCrash = suites.some(
      (s) => s.status === "failed" && (!Array.isArray(s.assertionResults) || s.assertionResults.length === 0),
    );
    if (hasSuiteCrash) {
      return { status: "ERROR", detail: "suite-level import/syntax/collection crash detected" };
    }
    // Require EVERY failed test task to be an assertion/property failure (allowlist, not blacklist).
    const failedAssertions = suites
      .flatMap((s) => s.assertionResults ?? [])
      .filter((a) => a.status === "failed");
    const isAssertionFailure = (a) => {
      const msgs = a.failureMessages ?? [];
      return (
        msgs.length > 0 &&
        msgs.every((msg) => /^(?:AssertionError:|Error: Property failed)/m.test(msg))
      );
    };
    if (failedAssertions.length === 0 || !failedAssertions.every(isAssertionFailure)) {
      return {
        status: "ERROR",
        detail: `unclassified/non-assertion test failure (failed=${failedAssertions.length})`,
      };
    }
    return {
      status: "KILLED",
      detail: `vitest exit 1 (${failedAssertions.length} verified assertion failure(s))`,
    };
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}

verifyBaseline();
let failures = 0;
for (const mutant of MUTANTS) {
  const outcome = runMutant(mutant);
  console.log(`[${outcome.status}] ${mutant.name} (${mutant.relPath}) — ${outcome.detail}`);
  if (outcome.status !== "KILLED") {
    failures++;
  }
}
console.log(`Summary: ${MUTANTS.length - failures}/${MUTANTS.length} security mutants killed.`);
process.exit(failures > 0 ? 1 : 0);
