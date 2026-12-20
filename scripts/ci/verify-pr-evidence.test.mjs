import test from "node:test";
import assert from "node:assert/strict";
import { validateTestReport, scanDiffText, validatePrBody } from "./verify-pr-evidence.mjs";

test("validateTestReport passes on clean 100% passing report", () => {
  const errors = validateTestReport({
    status: "passed",
    total: 18,
    passed: 18,
    failed: 0,
    skipped: 0,
  });
  assert.deepEqual(errors, []);
});

test("validateTestReport rejects skipped, failed, or zero tests", () => {
  assert.ok(
    validateTestReport({ status: "passed", total: 10, passed: 9, failed: 0, skipped: 1 }).length > 0
  );
  assert.ok(
    validateTestReport({ status: "failed", total: 10, passed: 9, failed: 1, skipped: 0 }).length > 0
  );
  assert.ok(
    validateTestReport({ status: "passed", total: 0, passed: 0, failed: 0, skipped: 0 }).length > 0
  );
});

test("scanDiffText rejects spoofable identity headers and placeholder hashes in production code", () => {
  const badDiff = [
    "+++ b/crates/meilisearch/src/routes/batch1.rs",
    '+let tenant = req.headers().get("x-tenant-id");',
    "+let digest = fnv1a_64(bytes);",
    "+todo!()",
  ].join("\n");

  const errors = scanDiffText(badDiff);
  assert.equal(errors.length, 3);
});

test("scanDiffText allows test files and #[cfg(test)] blocks", () => {
  const testDiff = [
    "+++ b/crates/granola-auth-guard/src/lib.rs",
    "+#[cfg(test)]",
    "+mod tests {",
    '+    let spoof = "x-tenant-id";',
    "+}",
  ].join("\n");

  assert.deepEqual(scanDiffText(testDiff), []);
});

test("validatePrBody rejects auto-closing master tracker issues #6 and #7", () => {
  const bad = "## Summary\nCloses #6\n## Verification\nAll tests pass.";
  const errors = validatePrBody(bad);
  assert.equal(errors.length, 1);

  const good = "## Summary\nPart of #6 (R24-F01..R24-F05)\n## Verification\nAll tests pass.";
  assert.deepEqual(validatePrBody(good), []);
});
