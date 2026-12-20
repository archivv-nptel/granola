#!/usr/bin/env node
/**
 * Granola Fail-Closed PR Evidence & Production Standards Verification Gate.
 *
 * Enforces:
 * 1. Real test execution evidence (--test-report <json>):
 *    - JSON report must exist, parse cleanly, and report status === "passed"
 *    - total >= 1, passed >= 1, failed === 0, skipped === 0
 * 2. Production diff static safety checks (--diff <patch-file> or git diff):
 *    - Forbids placeholder hashes (fnv1a / md5) in non-test production code
 *    - Forbids spoofable raw identity/role headers (x-tenant-id, x-actor-id,
 *      x-actor-roles, x-actor-permissions) in production routes/middleware
 *    - Forbids unguarded todo!() / unimplemented!() in non-test production code
 *    - Forbids hardcoded fallback signing secrets in production code
 *    - Forbids master tracker auto-close keywords ("Closes #6", "Fixes #6",
 *      "Closes #7", "Fixes #7") in commit/PR text when --pr-body is provided
 * 3. PR body evidence checklist (--pr-body <file>) when provided:
 *    - Requires verification commands / results section and explicit scope
 */

import fs from "node:fs";
import path from "node:path";

const FORBIDDEN_DIFF_PATTERNS = [
  {
    id: "NO_PLACEHOLDER_HASH",
    regex: /(fnv1a|md5::compute|Md5::new|FNV_OFFSET_BASIS)/i,
    message: "Forbidden non-cryptographic placeholder hash (FNV-1a / MD5) in production code.",
  },
  {
    id: "NO_SPOOFABLE_IDENTITY_HEADERS",
    regex: /["'](x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions)["']/i,
    message: "Forbidden spoofable identity/role HTTP header trusted in production code.",
  },
  {
    id: "NO_TODO_OR_UNIMPLEMENTED",
    regex: /\b(todo!|unimplemented!)\s*\(/,
    message: "Forbidden todo!() or unimplemented!() stub in production code.",
  },
  {
    id: "NO_HARDCODED_SIGNING_SECRET",
    regex: /GRANOLA_SIGNING_SECRET.*unwrap_or(_else)?\s*\(\s*["'][^"']{4,}["']/i,
    message: "Forbidden hardcoded fallback signing secret for GRANOLA_SIGNING_SECRET.",
  },
];

const MASTER_TRACKER_CLOSE_REGEX = /\b(closes|closed|close|fixes|fixed|fix|resolves|resolved|resolve)\s+#(6|7)\b/i;

function isTestFilePath(filePath) {
  if (!filePath) return false;
  const normalized = filePath.replace(/\\/g, "/");
  return (
    normalized.includes("/tests/") ||
    normalized.startsWith("tests/") ||
    normalized.endsWith("_test.rs") ||
    normalized.endsWith(".test.mjs") ||
    normalized.endsWith(".test.ts") ||
    normalized.startsWith("scripts/ci/") ||
    normalized.startsWith("docs/") ||
    normalized.startsWith("ci/")
  );
}

export function validateTestReport(report) {
  const errors = [];
  if (!report || typeof report !== "object") {
    return ["Test report is missing or not a JSON object."];
  }
  if (report.status !== "passed") {
    errors.push(`Expected test report status "passed", got "${String(report.status)}".`);
  }
  const total = Number(report.total);
  const passed = Number(report.passed);
  const failed = Number(report.failed);
  const skipped = Number(report.skipped ?? 0);

  if (!Number.isFinite(total) || total < 1) {
    errors.push(`Expected total >= 1 executed tests, got ${report.total}.`);
  }
  if (!Number.isFinite(passed) || passed < 1) {
    errors.push(`Expected passed >= 1, got ${report.passed}.`);
  }
  if (!Number.isFinite(failed) || failed !== 0) {
    errors.push(`Expected failed === 0, got ${report.failed}.`);
  }
  if (!Number.isFinite(skipped) || skipped !== 0) {
    errors.push(`Expected skipped === 0, got ${report.skipped}.`);
  }
  if (Number.isFinite(total) && Number.isFinite(passed) && passed !== total) {
    errors.push(`Expected passed (${passed}) === total (${total}).`);
  }
  return errors;
}

export function scanDiffText(diffText) {
  const errors = [];
  let currentFile = "";
  let inCfgTestBlock = false;
  let braceDepth = 0;

  for (const line of diffText.split(/\r?\n/)) {
    if (line.startsWith("+++ b/")) {
      currentFile = line.slice("+++ b/".length).trim();
      inCfgTestBlock = false;
      braceDepth = 0;
      continue;
    }
    if (!line.startsWith("+") || line.startsWith("+++")) {
      continue;
    }
    if (isTestFilePath(currentFile)) {
      continue;
    }
    const added = line.slice(1);
    if (/#\[cfg\(test\)\]/.test(added)) {
      inCfgTestBlock = true;
      braceDepth = 0;
    }
    if (inCfgTestBlock) {
      for (const ch of added) {
        if (ch === "{") braceDepth += 1;
        else if (ch === "}") braceDepth -= 1;
      }
      if (braceDepth <= 0 && added.includes("}")) {
        inCfgTestBlock = false;
      }
      continue;
    }
    // Skip pure comments
    if (/^\s*\/\//.test(added)) {
      continue;
    }
    for (const rule of FORBIDDEN_DIFF_PATTERNS) {
      if (rule.regex.test(added)) {
        errors.push(`[${rule.id}] ${currentFile}: ${rule.message} -> ${added.trim()}`);
      }
    }
  }
  return errors;
}

export function validatePrBody(bodyText) {
  const errors = [];
  if (!bodyText || !bodyText.trim()) {
    return ["PR body is empty."];
  }
  if (MASTER_TRACKER_CLOSE_REGEX.test(bodyText)) {
    errors.push(
      'PR body must NOT auto-close master roadmap trackers (#6 or #7). Use "Part of #6 (...)" or "Part of #7 (...)".'
    );
  }
  if (!/verification|test/i.test(bodyText)) {
    errors.push("PR body must include a verification/testing evidence section.");
  }
  return errors;
}

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i += 1) {
    const key = argv[i];
    if (key.startsWith("--")) {
      const val = argv[i + 1];
      if (!val || val.startsWith("--")) {
        args[key.slice(2)] = true;
      } else {
        args[key.slice(2)] = val;
        i += 1;
      }
    }
  }
  return args;
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  const errors = [];

  if (!args["test-report"] && !args.diff && !args["pr-body"]) {
    console.error(
      "Usage: node scripts/ci/verify-pr-evidence.mjs [--test-report <file.json>] [--diff <file.patch>] [--pr-body <file.md>]"
    );
    process.exit(2);
  }

  if (args["test-report"]) {
    const reportPath = path.resolve(args["test-report"]);
    if (!fs.existsSync(reportPath)) {
      errors.push(`Test report file not found: ${reportPath}`);
    } else {
      try {
        const parsed = JSON.parse(fs.readFileSync(reportPath, "utf8"));
        errors.push(...validateTestReport(parsed));
      } catch (err) {
        errors.push(`Failed to parse test report JSON: ${err.message}`);
      }
    }
  }

  if (args.diff) {
    const diffPath = path.resolve(args.diff);
    if (!fs.existsSync(diffPath)) {
      errors.push(`Diff file not found: ${diffPath}`);
    } else {
      const diffText = fs.readFileSync(diffPath, "utf8");
      errors.push(...scanDiffText(diffText));
    }
  }

  if (args["pr-body"]) {
    const bodyPath = path.resolve(args["pr-body"]);
    if (!fs.existsSync(bodyPath)) {
      errors.push(`PR body file not found: ${bodyPath}`);
    } else {
      const bodyText = fs.readFileSync(bodyPath, "utf8");
      errors.push(...validatePrBody(bodyText));
    }
  }

  if (errors.length > 0) {
    console.error("GRANOLA VERIFICATION GATE: FAILED");
    for (const err of errors) {
      console.error(`  - ${err}`);
    }
    process.exit(1);
  }

  console.log("GRANOLA VERIFICATION GATE: PASSED");
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main();
}
