/**
 * Parser health: real WASM grammars load, hostile syntax recovers instead of
 * crashing, and the TypeScript dialect is scanned by the same rules.
 */
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { astAvailable } from "../dist/parse.js";
import { scanSource } from "../dist/engine.js";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

test("tree-sitter WASM is available (this build ships AST mode)", async () => {
  assert.equal(await astAvailable(), true);
});

test("edge-cases fixture parses without crashing", async () => {
  const code = fs.readFileSync(path.join(root, "examples", "edge-cases.js"), "utf8");
  const findings = await scanSource(code, "js");
  assert.ok(Array.isArray(findings));
});

test("pathological inputs do not crash individual scans", async () => {
  const nasty = [
    "",
    "\u{FEFF}const x = 1;", // BOM
    "// only a comment",
    "const s = `" + "${".repeat(50) + "`;",
    "(".repeat(200),
    "\t\n\r\n\t",
    "const é = `tpl ${`nested ${`deep ${`x`}`}`}; é();",
    "class A { #p = 1; static { void 0; } async *[Symbol.iterator]() {} }",
    "0..toString();",
    "a ?? b || c ? d?.[e] : f.g = h;",
  ];
  for (const code of nasty) {
    const findings = await scanSource(code, "js");
    assert.ok(Array.isArray(findings), "scan must return an array for: " + JSON.stringify(code.slice(0, 20)));
  }
});

test("scan completes on a large synthetic file (performance sanity)", async () => {
  const unit = 'function h(req, res) {\n  db.query("SELECT * FROM t WHERE a=" + req.query.a);\n  res.redirect(req.query.next);\n}\n';
  const code = unit.repeat(500);
  const t0 = Date.now();
  const findings = await scanSource(code, "js");
  const ms = Date.now() - t0;
  assert.ok(findings.length >= 1000, `expected many findings, got ${findings.length}`);
  assert.ok(ms < 60_000, `500-unit scan took ${ms}ms`);
});

test("TypeScript (best-effort) shares the rule set", async () => {
  const unsafe = 'function runGit(branch: string): string {\n  return exec("git log " + branch) as string;\n}';
  const on = await scanSource(unsafe, "ts");
  assert.ok(on.some((f) => f.ruleId === "CMD-001"), "CMD-001 must fire on TS too");
  const safe = 'function runGit(): string {\n  return exec("git log") as string;\n}';
  const off = await scanSource(safe, "ts");
  assert.ok(!off.some((f) => f.ruleId === "CMD-001"));
});

test("line and column point at the offending node, not the line start", async () => {
  const code = 'function f(db, x) {\n  return db.query("SELECT 1" + x);\n}\n';
  const findings = await scanSource(code, "js");
  const sql = findings.find((f) => f.ruleId === "SQL-001");
  assert.ok(sql, "SQL-001 should fire");
  assert.equal(sql.line, 2);
  // Column should be on `query` (position of the method identifier), not 1.
  const line2 = code.split("\n")[1];
  assert.equal(line2[sql.column - 1], "q", `expected column on 'query', got line: ${line2}`);
});
