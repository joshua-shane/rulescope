/**
 * Coverage gate (mirrors scripts/rule-coverage.mjs): every registry rule must
 * fire on the vulnerable fixture, the safe fixture must be empty, and no rule
 * may be dead code.
 */
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { scanSource } from "../dist/engine.js";
import { allRuleMeta } from "../dist/registry.js";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

test("every rule fires at least once on examples/vulnerable.js", async () => {
  const code = fs.readFileSync(path.join(root, "examples", "vulnerable.js"), "utf8");
  const findings = await scanSource(code, "js");
  const fired = new Set(findings.map((f) => f.ruleId));
  const missing = allRuleMeta().filter((r) => !fired.has(r.id)).map((r) => r.id);
  assert.deepEqual(missing, [], `rules that never fire: ${missing.join(", ")}`);
});

test("examples/safe.js yields zero findings", async () => {
  const code = fs.readFileSync(path.join(root, "examples", "safe.js"), "utf8");
  const findings = await scanSource(code, "js");
  assert.deepEqual(findings.map((f) => `${f.ruleId}@${f.line}`), [], "safe fixture must not trigger any rule");
});

test("AST-mode findings cluster on the annotated trigger lines", async () => {
  const code = fs.readFileSync(path.join(root, "examples", "vulnerable.js"), "utf8");
  const findings = await scanSource(code, "js");
  assert.ok(findings.length >= allRuleMeta().length, "at least one finding per rule");
  // The trigger comments `// -- RULE-ID:` name the rule; at least one finding
  // for each such rule must be on a line AFTER its comment and within 6 lines.
  const commentLines = [...code.matchAll(/\/\/ -- ([A-Z]{3}-\d{3})/g)].map((m) => ({ id: m[1], line: code.slice(0, m.index).split("\n").length }));
  for (const c of commentLines) {
    const any = findings.some((f) => f.ruleId === c.id && f.line >= c.line && f.line <= c.line + 6);
    assert.ok(any, `${c.id} should fire near its annotation at line ${c.line}`);
  }
});
