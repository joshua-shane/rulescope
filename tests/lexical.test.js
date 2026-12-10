/**
 * Lexical fallback patterns. The engine ships AST mode as primary; these
 * line-scoped patterns exist so a WASM-less environment degrades to
 * documented low-confidence matches instead of zero coverage. Pinned here so
 * "fallback exists" never rots into "fallback is broken".
 */
import test from "node:test";
import assert from "node:assert/strict";
import { ALL_RULES, rulesForLang } from "../dist/registry.js";

const lineHits = (rule, lines) => lines.filter((l) => rule.lexical.test(l));

function rule(id) {
  const r = ALL_RULES.find((x) => x.id === id);
  assert.ok(r, id + " exists");
  return r;
}

test("every rule ships a usable lexical fallback pattern", () => {
  for (const r of rulesForLang("js")) {
    assert.ok(r.lexical instanceof RegExp, `${r.id} needs a lexical fallback`);
    assert.ok(!r.lexical.global, `${r.id} fallback must not be stateful (/g)`);
  }
});

test("fallbacks fire on the obvious unsafe lines", () => {
  assert.ok(lineHits(rule("CMD-001"), ['cp.exec("ls " + dir)']).length === 1);
  assert.ok(lineHits(rule("SQL-002"), ["db.query(`SELECT ${req.query.x}`)"]).length === 1);
  assert.ok(lineHits(rule("TLS-001"), ["request(url, { rejectUnauthorized: false })"]).length === 1);
  assert.ok(lineHits(rule("CRY-001"), ['crypto.createHash("md5")']).length === 1);
  assert.ok(lineHits(rule("PRO-001"), ["obj.__proto__ = x"]).length === 1);
  assert.ok(lineHits(rule("EVL-001"), ["eval(payload)"]).length === 1);
});

test("fallbacks stay silent on obviously safe lines", () => {
  assert.equal(lineHits(rule("CMD-001"), ['exec("git status");']).length, 0);
  assert.equal(lineHits(rule("CRY-001"), ['crypto.createHash("sha256")']).length, 0);
  assert.equal(lineHits(rule("TLS-001"), ["{ rejectUnauthorized: true }"]).length, 0);
  assert.equal(lineHits(rule("SQL-002"), ['db.query("SELECT 1", [id])']).length, 0);
});
