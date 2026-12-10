/**
 * Suppression contract — the distinction the sibling repo got wrong:
 * own-line directives apply to the NEXT line, trailing directives apply to
 * THEIR OWN line. Conflating them silently hides findings.
 */
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanSource } from "../dist/engine.js";
import { collectSuppressions, isSuppressed, writeBaseline, loadBaseline, applyBaseline, fingerprintOf } from "../dist/suppress.js";

const MD5 = 'return crypto.createHash("md5").update(x).digest("hex");';

test("own-line directive suppresses the NEXT line", async () => {
  const code = [
    "function a() {",
    "  // rulescope:ignore CRY-001 audited legacy digest",
    "  " + MD5,
    "}",
  ].join("\n");
  const findings = await scanSource(code, "js");
  assert.equal(findings.filter((f) => f.ruleId === "CRY-001").length, 0);
});

test("trailing directive suppresses its OWN line only", async () => {
  const code = [
    "function a() {",
    "  " + MD5 + " // rulescope:ignore CRY-001 audited",
    "}",
  ].join("\n");
  const findings = await scanSource(code, "js");
  assert.equal(findings.filter((f) => f.ruleId === "CRY-001").length, 0);
});

test("trailing directive does NOT leak onto the next line", async () => {
  const code = [
    "function a() {",
    "  const y = String(x); // rulescope:ignore CRY-001 misplaced",
    "  " + MD5,
    "}",
  ].join("\n");
  const findings = await scanSource(code, "js");
  assert.equal(findings.filter((f) => f.ruleId === "CRY-001").length, 1, "the second md5 line must still be reported");
});

test("own-line directive does NOT suppress the line it sits on", async () => {
  const code = ["  " + MD5, "// rulescope:ignore CRY-001 applies to next, not previous"].join("\n");
  const findings = await scanSource(code, "js");
  assert.equal(findings.filter((f) => f.ruleId === "CRY-001").length, 1);
});

test("directive must name the rule id to suppress it", async () => {
  const code = ["// rulescope:ignore CRY-002 wrong rule", "  " + MD5].join("\n");
  const findings = await scanSource(code, "js");
  assert.equal(findings.filter((f) => f.ruleId === "CRY-001").length, 1);
});

test("block-comment own-line directive works", () => {
  const lines = ["/* rulescope:ignore SQL-001 reviewed */", "db.query(" + '"a" + b);'];
  const sup = collectSuppressions("x.js", lines).byFile.get("x.js");
  assert.ok(sup.has("SQL-001:2"));
});

test("isSuppressed honours multi-line finding ranges", () => {
  const sup = new Map([["a.js", new Set(["SQL-001:3"])]]);
  assert.ok(isSuppressed(sup, { ruleId: "SQL-001", file: "a.js", line: 2, endLine: 4 }));
  assert.ok(!isSuppressed(sup, { ruleId: "SQL-001", file: "a.js", line: 6 }));
});

test("baseline round-trips and filters", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "rulescope-"));
  const file = path.join(dir, "baseline.json");
  const finding = {
    id: "CRY-001@a.js:2:3",
    ruleId: "CRY-001",
    title: "t",
    severity: "medium",
    file: "a.js",
    line: 2,
    column: 3,
    snippet: "crypto.createHash(\"md5\")",
    description: "d",
    remediation: "r",
    referenceUrl: "u",
    confidence: "high",
    cwe: "CWE-327",
  };
  writeBaseline(file, [finding]);
  const loaded = loadBaseline(file);
  assert.equal(loaded.entries.length, 1);
  const { kept, baselined } = applyBaseline([finding], loaded);
  assert.equal(baselined, 1);
  assert.equal(kept.length, 0);
  // A different snippet no longer matches — baselines pin findings, not rules.
  const other = { ...finding, snippet: 'crypto.createHash("sha256")' };
  assert.notEqual(fingerprintOf(other), fingerprintOf(finding));
  fs.rmSync(dir, { recursive: true, force: true });
});
