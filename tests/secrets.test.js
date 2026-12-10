/**
 * Secret detection: format validators are proven against credential-shaped
 * values assembled AT RUNTIME from fragments (tests/values.mjs) — a contiguous
 * credential-shaped string never exists on disk in this repository. The
 * entropy/name logic and the fixture-hygiene rule are pinned here too.
 */
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { KNOWN_TOKEN_PATTERNS, looksLikeHardcodedSecret } from "../dist/rules/crypto.js";
import { entropyOf } from "../dist/util.js";
import { scanSource } from "../dist/engine.js";
import { join, synthetic } from "./values.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

test("assembled values are format-exact (proven by length + alphabet, not by eye)", () => {
  assert.equal(synthetic.githubPat.length, 4 + 36);
  assert.match(synthetic.githubPat, /^ghp_[A-Za-z0-9]{36}$/);
  assert.match(synthetic.awsAccess, /^AKIA[0-9A-Z]{16}$/);
  assert.match(synthetic.npmToken, /^npm_[A-Za-z0-9]{36}$/);
});

test("known-token validators fire on the assembled shapes", () => {
  const names = KNOWN_TOKEN_PATTERNS.map((p) => p.name);
  for (const value of Object.values(synthetic)) {
    assert.ok(
      KNOWN_TOKEN_PATTERNS.some((p) => p.re.test(value)),
      `no validator matched ${value.slice(0, 6)}… (${names.join("/")})`
    );
  }
});

test("SEC-001 fires on a format-exact credential in code", async () => {
  // The credential exists only as a runtime concatenation; the scanned source
  // is BUILT in memory and never written to disk.
  const code = join("const githubToken = \"", synthetic.githubPat, "\";\n");
  const findings = await scanSource(code, "js");
  assert.ok(findings.some((f) => f.ruleId === "SEC-001"));
});

test("placeholder and prose values never count as secrets", () => {
  const neg = ["changeme", "YOUR_API_KEY_HERE", "sk_live_", "<token>", "{{ vault.token }}", "process.env.DEPLOY_TOKEN", "the quick brown fox"];
  for (const v of neg) assert.equal(looksLikeHardcodedSecret("apiToken", v, entropyOf), false, JSON.stringify(v) + " must not fire");
  assert.equal(looksLikeHardcodedSecret("appTitle", "Dashboards-R-Us", entropyOf), false, "non-secret name is not enough");
  assert.equal(looksLikeHardcodedSecret("apiToken", "a7Fk29dQ4mZx8Lp1R6tN3wYb5cE0gH", entropyOf), true);
  assert.equal(looksLikeHardcodedSecret("accessKey", join("0123456789abcdef".split("").reverse().join(""), "fedcba0987654321"), entropyOf), true, "hex key under a secret-ish name");
});

test("entropy helper behaves", () => {
  assert.ok(entropyOf("aaaa") < 0.01);
  assert.ok(entropyOf("a7Fk29dQ4mZx8Lp1") > 3);
});

test("fixture hygiene: no credential-shaped literal is committed anywhere in this repo", () => {
  // The rule's own repository must pass its own hygiene: known credential
  // formats may only exist as regex sources, never as contiguous literals.
  const dirs = ["src", "tests", "examples", "scripts", "docs"];
  const bad = [];
  for (const d of dirs) {
    const abs = path.join(root, d);
    if (!fs.existsSync(abs)) continue;
    for (const f of fs.readdirSync(abs, { recursive: true })) {
      const file = String(f);
      if (!/\.(js|mjs|ts|md|json)$/.test(file)) continue;
      const text = fs.readFileSync(path.join(abs, file), "utf8");
      for (const { name, re } of KNOWN_TOKEN_PATTERNS) {
        // Strip the validator definitions themselves before scanning.
        const stripped = text.replace(/\/\\b[A-Za-z0-9\\[\/\].+_*\-]+\\b\/[a-z]*/g, "");
        if (name !== "PEM private key" && re.test(stripped)) bad.push(`${d}/${file}: ${name}`);
        if (name === "PEM private key" && /-----BEGIN [A-Z ]*PRIVATE KEY-----\n[A-Za-z0-9+/=]/.test(stripped)) bad.push(`${d}/${file}: ${name}`);
      }
    }
  }
  assert.deepEqual(bad, [], "committed credential-shaped values: " + bad.join(", "));
});
