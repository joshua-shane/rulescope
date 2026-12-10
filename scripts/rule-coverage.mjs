/**
 * Per-rule firing coverage gate.
 *
 * Every rule in the registry must fire at least once on examples/vulnerable.js
 * — otherwise a broken query silently ships as "no findings" and looks like a
 * clean codebase. CI runs this as its own step; tests/coverage.test.js asserts
 * the same through the API.
 */
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { allRuleMeta } from "../dist/registry.js";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const run = spawnSync(process.execPath, [path.join(root, "dist", "cli.js"), "--format", "json", path.join(root, "examples", "vulnerable.js")], {
  cwd: root,
  encoding: "utf8",
  maxBuffer: 32 * 1024 * 1024,
});

// Exit 1 is the EXPECTED outcome for the vulnerable fixture; 2 means something broke.
if (run.status !== 1 && run.status !== 0) {
  console.error(`scan of examples/vulnerable.js failed (exit ${run.status}): ${run.stderr}`);
  process.exit(2);
}

const result = JSON.parse(run.stdout);
const fired = new Set(result.findings.map((f) => f.ruleId));
const expected = allRuleMeta().map((r) => r.id);
const missing = expected.filter((id) => !fired.has(id));

if (missing.length > 0) {
  console.error(`coverage gate FAILED — ${missing.length} rule(s) never fire on the vulnerable fixture:`);
  for (const id of missing) console.error(`  ${id}`);
  process.exit(1);
}
console.log(`coverage gate OK — all ${expected.length} rules fire on examples/vulnerable.js (${result.findings.length} findings)`);
