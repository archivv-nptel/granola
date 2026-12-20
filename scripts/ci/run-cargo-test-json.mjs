#!/usr/bin/env node
/**
 * Runs `cargo test` for one or more workspace crates and emits a normalized
 * JSON test report validated by `scripts/ci/verify-pr-evidence.mjs`.
 *
 * Usage:
 *   node scripts/ci/run-cargo-test-json.mjs --out <report.json> -- -p granola-auth-guard
 */

import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const argv = process.argv.slice(2);
const sepIdx = argv.indexOf("--");
const ownArgs = sepIdx >= 0 ? argv.slice(0, sepIdx) : argv;
const cargoArgs = sepIdx >= 0 ? argv.slice(sepIdx + 1) : [];

let outPath = "test-report.json";
for (let i = 0; i < ownArgs.length; i += 1) {
  if (ownArgs[i] === "--out" && ownArgs[i + 1]) {
    outPath = ownArgs[i + 1];
    i += 1;
  }
}

const fullArgs = ["test", ...cargoArgs];
const startedAt = new Date().toISOString();
const result = spawnSync("cargo", fullArgs, {
  encoding: "utf8",
  env: process.env,
  maxBuffer: 64 * 1024 * 1024,
});

const combined = `${result.stdout || ""}\n${result.stderr || ""}`;
process.stdout.write(result.stdout || "");
process.stderr.write(result.stderr || "");

let passed = 0;
let failed = 0;
let skipped = 0;
const suites = [];

const summaryRegex =
  /test result:\s+(ok|FAILED)\.\s+(\d+)\s+passed;\s+(\d+)\s+failed;\s+(\d+)\s+ignored;\s+(\d+)\s+measured;\s+(\d+)\s+filtered out/g;

let match;
while ((match = summaryRegex.exec(combined)) !== null) {
  const suitePassed = Number(match[2]);
  const suiteFailed = Number(match[3]);
  const suiteIgnored = Number(match[4]);
  passed += suitePassed;
  failed += suiteFailed;
  skipped += suiteIgnored;
  suites.push({
    status: match[1] === "ok" ? "passed" : "failed",
    passed: suitePassed,
    failed: suiteFailed,
    skipped: suiteIgnored,
  });
}

const total = passed + failed + skipped;
const status = result.status === 0 && failed === 0 && skipped === 0 && total > 0 ? "passed" : "failed";

const report = {
  schemaVersion: 1,
  runner: "cargo test",
  command: `cargo ${fullArgs.join(" ")}`,
  startedAt,
  finishedAt: new Date().toISOString(),
  exitCode: result.status ?? 1,
  status,
  total,
  passed,
  failed,
  skipped,
  suites,
};

const absOut = path.resolve(outPath);
fs.mkdirSync(path.dirname(absOut), { recursive: true });
fs.writeFileSync(absOut, `${JSON.stringify(report, null, 2)}\n`, "utf8");
console.log(`Wrote JSON test report to ${absOut} (${passed}/${total} passed, ${failed} failed, ${skipped} skipped).`);

process.exit(status === "passed" ? 0 : 1);
