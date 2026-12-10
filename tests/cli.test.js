/**
 * CLI contract: exit codes, formats, filters, config, baseline — all through
 * the real binary, offline.
 */
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const cli = path.join(root, "dist", "cli.js");

function run(args, opts = {}) {
  const r = spawnSync(process.execPath, [cli, ...args], { cwd: root, encoding: "utf8", ...opts });
  return { code: r.status, stdout: r.stdout, stderr: r.stderr };
}

test("vulnerable fixture exits 1 with a severity spread", () => {
  const r = run(["examples/vulnerable.js"]);
  assert.equal(r.code, 1);
  const j = run(["--format", "json", "examples/vulnerable.js"]);
  const out = JSON.parse(j.stdout);
  assert.ok(out.findings.length >= 27);
  assert.equal(out.parserMode, "ast");
  const sevs = new Set(out.findings.map((f) => f.severity));
  for (const want of ["critical", "high", "medium", "low"]) assert.ok(sevs.has(want), `expected ${want} findings`);
});

test("safe fixture exits 0 with no findings", () => {
  const r = run(["examples/safe.js"]);
  assert.equal(r.code, 0);
  const out = JSON.parse(run(["--json", "examples/safe.js"]).stdout);
  assert.equal(out.findings.length, 0);
});

test("edge-cases fixture scans without crashing", () => {
  const r = run(["--json", "examples/edge-cases.js"]);
  assert.ok(r.code === 0 || r.code === 1, `exit ${r.code} should be a clean verdict, not an error`);
  const out = JSON.parse(r.stdout);
  assert.ok(out.filesScanned >= 1);
});

test("--version and --help", () => {
  const v = run(["--version"]);
  assert.equal(v.code, 0);
  assert.match(v.stdout, /^rulescope \d+\.\d+\.\d+/);
  const h = run(["--help"]);
  assert.equal(h.code, 0);
  assert.match(h.stdout, /USAGE/);
});

test("usage errors exit 2", () => {
  assert.equal(run(["--bogus-flag"]).code, 2);
  assert.equal(run(["--format", "xml", "examples"]).code, 2);
  assert.equal(run(["examples/definitely-missing.js"]).code, 2);
});

test("--lang python is refused honestly (roadmap, exit 2)", () => {
  const r = run(["--lang", "python", "examples"]);
  assert.equal(r.code, 2);
  assert.match(r.stderr, /roadmap/i);
});

test("--only-rule and --exclude-rule filter the run", () => {
  const only = JSON.parse(run(["--json", "--only-rule", "CRY-001", "examples/vulnerable.js"]).stdout);
  assert.ok(only.findings.length > 0);
  assert.ok(only.findings.every((f) => f.ruleId === "CRY-001"));
  const ex = JSON.parse(run(["--json", "--exclude-rule", "CRY-001", "--exclude-rule", "CRY-002", "--exclude-rule", "CRY-003", "examples/vulnerable.js"]).stdout);
  assert.ok(!ex.findings.some((f) => f.ruleId.startsWith("CRY-00")));
});

test("--fail-on raises or lowers the gate", () => {
  // A file whose only medium+ finding is CRY-001 passes when gated on critical.
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "rulescope-cli-"));
  const f = path.join(dir, "weak-hash.js");
  fs.writeFileSync(f, 'const d = crypto.createHash("md5").update(x).digest("hex");\nconst s = crypto.createHash("sha1").update(y).digest("hex");\n', "utf8");
  assert.equal(run([f]).code, 1, "medium findings fail the default medium gate");
  assert.equal(run(["--fail-on", "critical", f]).code, 0, "no critical findings on this file");
  assert.equal(run(["--fail-on", "low", f]).code, 1);
  fs.rmSync(dir, { recursive: true, force: true });
});

test("--json findings carry the full schema", () => {
  const out = JSON.parse(run(["--json", "examples/vulnerable.js"]).stdout);
  const f = out.findings[0];
  for (const key of ["id", "ruleId", "title", "severity", "file", "line", "column", "snippet", "description", "remediation", "referenceUrl", "confidence", "cwe"]) {
    assert.ok(key in f, `missing ${key}`);
  }
  assert.match(f.cwe, /^CWE-\d+$/);
  assert.ok(f.file.includes("vulnerable.js") && !path.win32.isAbsolute(f.file) && !f.file.includes("\\"), "file is repo-relative with forward slashes");
  assert.ok(f.column >= 1 && f.line >= 1);
});

test("--format sarif is a valid SARIF 2.1.0 log with severity mapping", () => {
  const out = JSON.parse(run(["--format", "sarif", "examples/vulnerable.js"]).stdout);
  assert.equal(out.version, "2.1.0");
  const run0 = out.runs[0];
  assert.ok(run0.tool.driver.rules.length >= 18);
  const byLevel = { error: 0, warning: 0, note: 0 };
  for (const r of run0.results) {
    assert.ok(["error", "warning", "note"].includes(r.level));
    byLevel[r.level]++;
    assert.ok(r.locations[0].physicalLocation.region.startLine >= 1);
    assert.ok(r.locations[0].physicalLocation.region.startColumn >= 1);
  }
  assert.ok(byLevel.error > 0 && byLevel.warning > 0, "expected a spread of levels");
  const rule = run0.tool.driver.rules.find((x) => x.id === "SQL-001");
  assert.ok(rule.helpUri.startsWith("http"));
  assert.ok(rule.properties.tags.some((t) => t.includes("cwe")));
});

test("--no-color strips ANSI, table output groups by file", () => {
  const r = run(["--no-color", "examples/vulnerable.js"]);
  assert.ok(!r.stdout.includes("\x1b["), "no ANSI in --no-color output");
  assert.match(r.stdout, /vulnerable\.js/);
});

test("--config file supplies failOn and exclusions", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "rulescope-cfg-"));
  const cfg = path.join(dir, "cfg.json");
  // Gate on critical and exclude every critical rule: findings remain (gate 0),
  // proving both failOn and excludeRules took effect.
  fs.writeFileSync(cfg, JSON.stringify({ failOn: "critical", excludeRules: ["SEC-001", "SQL-002", "CMD-002", "EVL-001", "PAT-002", "DES-002"] }), "utf8");
  const r = run(["--config", cfg, "--json", "examples/vulnerable.js"]);
  assert.equal(r.code, 0, "no non-excluded critical findings remain");
  const out = JSON.parse(r.stdout);
  assert.ok(out.findings.length > 0, "medium/high findings still listed");
  assert.ok(!out.findings.some((f) => f.ruleId === "SEC-001"));
  assert.ok(!out.findings.some((f) => f.severity === "critical"));
  fs.rmSync(dir, { recursive: true, force: true });
});

test("baseline write + apply silences known findings", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "rulescope-bl-"));
  const bl = path.join(dir, "baseline.json");
  const src = path.join(dir, "weak.js");
  fs.writeFileSync(src, 'const d = crypto.createHash("md5").update(x).digest("hex");\n', "utf8");
  assert.equal(run([src]).code, 1);
  assert.equal(run(["--write-baseline", bl, src]).code, 1);
  assert.ok(fs.existsSync(bl));
  assert.equal(run(["--baseline", bl, src]).code, 0, "baselined findings are hidden");
  fs.rmSync(dir, { recursive: true, force: true });
});

test("--ignore glob skips files", () => {
  const r = run(["--json", "--ignore", "**/vulnerable.js", "examples"]);
  const out = JSON.parse(r.stdout);
  assert.ok(!out.findings.some((f) => f.file.endsWith("vulnerable.js")));
});

test("rules command lists every rule", () => {
  const r = run(["rules"]);
  assert.equal(r.code, 0);
  const lines = r.stdout.trim().split(/\r?\n/);
  assert.match(lines[lines.length - 1], /(\d+) rules/);
  assert.ok(lines.length >= 28);
  const j = JSON.parse(run(["rules", "--json"]).stdout);
  assert.ok(j.every((x) => x.id && x.severity && x.cwe && x.semantic !== undefined));
});
