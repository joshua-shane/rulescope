/**
 * Registry integrity: the schema promises the CLI, SARIF and docs rely on.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { ALL_RULES, allRuleMeta, ruleById, rulesForLang } from "../dist/registry.js";

test("rule ids are unique and well-formed", () => {
  const ids = ALL_RULES.map((r) => r.id);
  assert.equal(new Set(ids).size, ids.length, "duplicate ids");
  for (const id of ids) assert.match(id, /^[A-Z][A-Z0-9]{1,6}-\d{3}$/, `${id} must match the suppression grammar`);
});

test("at least 18 rules ship and at least 8 are AST-semantic", () => {
  assert.ok(ALL_RULES.length >= 18, `got ${ALL_RULES.length}`);
  assert.ok(ALL_RULES.filter((r) => r.semantic).length >= 8);
});

test("every rule carries full metadata, a real CWE, and a code-block remediation", () => {
  for (const r of ALL_RULES) {
    for (const key of ["title", "description", "remediation", "referenceUrl", "category"]) {
            const min = key === "category" ? 3 : 10;
      assert.ok(typeof r[key] === "string" && r[key].length >= min, `${r.id}.${key} too short`);
    }
    assert.match(r.cwe, /^CWE-\d{2,4}$/, `${r.id} cwe`);
    assert.match(r.referenceUrl, /^https:\/\//, `${r.id} referenceUrl`);
    assert.ok(r.remediation.includes("```"), `${r.id} remediation needs a code block`);
    assert.ok(["critical", "high", "medium", "low", "info"].includes(r.severity), `${r.id} severity`);
    assert.ok(["high", "medium", "low"].includes(r.confidence), `${r.id} confidence`);
    assert.ok(r.query.trim().length > 0 && r.lexical, `${r.id} needs both a query and a fallback`);
  }
});

test("CWE ids are from the real enumeration (no invented values)", () => {
  const known = new Set([
    "CWE-22", "CWE-78", "CWE-89", "CWE-94", "CWE-95", "CWE-117", "CWE-129", "CWE-295", "CWE-306", "CWE-326", "CWE-327", "CWE-330", "CWE-502", "CWE-601",
    "CWE-611", "CWE-625", "CWE-789", "CWE-798", "CWE-942", "CWE-1204", "CWE-1321", "CWE-1333",
  ]);
  for (const r of ALL_RULES) assert.ok(known.has(r.cwe), `${r.id} has unexpected CWE ${r.cwe}`);
});

test("JS is the primary language with full coverage; TS rides the same rule set", () => {
  assert.equal(rulesForLang("js").length, ALL_RULES.length);
  assert.ok(rulesForLang("ts").length >= Math.floor(ALL_RULES.length * 0.8));
});

test("metadata view is serialisable and ruleById round-trips", () => {
  const meta = allRuleMeta();
  const json = JSON.parse(JSON.stringify(meta));
  assert.equal(json.length, meta.length);
  for (const m of meta) assert.equal(typeof ruleById(m.id)?.query, "string");
});

test("all required rule categories are represented", () => {
  const prefixes = new Set(ALL_RULES.map((r) => r.id.split("-")[0]));
  for (const p of ["CMD", "SQL", "DES", "PAT", "CRY", "SEC", "TLS", "XML", "RDX", "PRO", "EVL", "RND", "CORS", "AUTH", "BND", "RED", "LOG"]) {
    assert.ok(prefixes.has(p), `category ${p} missing`);
  }
});
