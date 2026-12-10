import type { Rule } from "../types.js";
import { hasDescendant, named, stringBody } from "../ast.js";

/**
 * Known token-format shapes as PATTERNS only. No credential-shaped literal
 * appears anywhere in this repository — see README "Fixture hygiene". The
 * format-exactness of each pattern is proven in tests against values assembled
 * from fragments at runtime.
 */
export const KNOWN_TOKEN_PATTERNS: { name: string; re: RegExp }[] = [
  { name: "GitHub token", re: /\bgh[pousr]_[A-Za-z0-9]{36}\b/ },
  { name: "AWS access key", re: /\bAKIA[0-9A-Z]{16}\b/ },
  { name: "Stripe live key", re: /\bsk_live_[0-9a-zA-Z]{24,}\b/ },
  { name: "Slack token", re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  { name: "SendGrid key", re: /\bSG\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}\b/ },
  { name: "npm token", re: /\bnpm_[A-Za-z0-9]{36}\b/ },
  { name: "Google API key", re: /\bAIza[0-9A-Za-z_\-]{35}\b/ },
  { name: "GitLab PAT", re: /\bglpat-[A-Za-z0-9_\-]{20}\b/ },
  { name: "PEM private key", re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ },
];

const SECRET_NAME = /(password|passwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|auth)/i;
const PLACEHOLDER = /(changeme|placeholder|replace_?me|example|dummy|sample|your[_-]|<.*>|\$\{|\{\{|process\.env|\*{3,}|xxxx)/i;
const MIN_LEN = 12;
const MIN_ENTROPY = 2.5;

/** Shared value judgement for SEC-001, exported so tests can pin the thresholds. */
export function looksLikeHardcodedSecret(name: string, value: string, entropy: (s: string) => number): boolean {
  if (!SECRET_NAME.test(name)) return false;
  for (const { re } of KNOWN_TOKEN_PATTERNS) if (re.test(value)) return true;
  const v = value.trim();
  if (v.length < MIN_LEN) return false;
  if (PLACEHOLDER.test(v)) return false;
  // Prose filter: credential blobs do not contain spaces, and they mix
  // character classes (lowercase/uppercase/digits/symbols). "the quick brown
  // fox" has high raw entropy but only one class — it is not a key.
  if (/\s/.test(v)) return false;
  const classes = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((re) => re.test(v)).length;
  if (classes < 3 && !/^[0-9a-f]{32,}$/i.test(v)) return false;
  return entropy(v) >= MIN_ENTROPY;
}

const NAME_VALUE_QUERY = `
(variable_declarator name: (identifier) @nm value: (string) @val)
(pair key: [(property_identifier) @nk (string) @nk] value: (string) @pv)
(assignment_expression left: (member_expression property: (property_identifier) @an) right: (string) @av)
`;

function pairName(node: import("web-tree-sitter").Node | undefined): string {
  if (!node) return "";
  return node.type === "string" ? stringBody(node) : node.text;
}

export const SEC001: Rule = {
  id: "SEC-001",
  title: "Hardcoded secret in string literal",
  severity: "critical",
  confidence: "high",
  cwe: "CWE-798",
  category: "Secrets",
  langs: ["js", "ts"],
  semantic: true,
  description:
    "A credential-shaped value is assigned under a secret-ish name (token/secret/password/api key/…). Detection joins two AST facts — the binding " +
    "name and the literal's content — then filters: known provider formats fire directly; otherwise the literal must clear length + entropy thresholds, " +
    "so placeholders like `\"changeme\"`, short values, and `process.env` lookups stay silent.",
  remediation:
    "Load secrets from the environment or a secret manager at runtime:\n\n```js\nconst deployToken = process.env.DEPLOY_TOKEN; // injected by CI\n```",
  referenceUrl: "https://cwe.mitre.org/data/definitions/798.html",
  query: NAME_VALUE_QUERY,
  anchor: "nm",
  predicate: (m) => {
    let nm = m.get("nm")?.text ?? "";
    if (!nm) nm = pairName(m.get("nk"));
    if (!nm) nm = m.get("an")?.text ?? "";
    const val = m.get("val") ?? m.get("pv") ?? m.get("av");
    if (!val) return false;
    const raw = stringBody(val);
    return looksLikeHardcodedSecret(nm, raw, ENTROPY);
  },
  lexical: /(password|secret|token|api[_-]?key|access[_-]?key)\s*[:=]\s*["'][A-Za-z0-9+/=_\-.]{12,}["']/i,
};

/** Entropy source is injected to keep the rule object dependency-free. */
let ENTROPY: (s: string) => number = () => 0;
export function setEntropyImpl(fn: (s: string) => number): void {
  ENTROPY = fn;
}

const CRY_QUERY = `
(call_expression
  function: (member_expression object: (identifier) @mod property: (property_identifier) @m)
  arguments: (arguments) @args)
`;

function cryptoArgs(m: import("web-tree-sitter").Node | undefined): import("web-tree-sitter").Node[] {
  return m ? named(m) : [];
}

const WEAK_HASH = new Set(["md5", "sha1", "md5-sha1"]);
const WEAK_CIPHER_PREFIXES = ["des", "des3", "3des", "arcfour", "rc2", "rc4", "blowfish", "bf-", "idea", "seed", "cast"];;
const ECB = /(^|-)ecb($|-)/;

function cryptoMod(m: import("web-tree-sitter").Node | undefined): boolean {
  return !!m && m.text === "crypto";
}

export const CRY001: Rule = {
  id: "CRY-001",
  title: "Weak hash algorithm",
  severity: "medium",
  confidence: "high",
  cwe: "CWE-327",
  category: "Weak cryptography",
  langs: ["js", "ts"],
  semantic: true,
  description:
    "`crypto.createHash` is called with md5 or sha1. Both are broken for collision resistance — signatures, integrity checks, and password hashes built on " +
    "them can be forged. The algorithm is read from the string literal node, so `createHash(ALGO)` indirect calls are not misjudged as safe by text search.",
  remediation:
    "Use SHA-256 or better for digests, and a memory-hard function for passwords:\n\n```js\nimport { createHash, scrypt } from \"node:crypto\";\ncreateHash(\"sha256\").update(payload).digest(\"hex\");\n```",
  referenceUrl: "https://cwe.mitre.org/data/definitions/327.html",
  query: CRY_QUERY,
  anchor: "m",
  widen: "args",
  predicate: (m) => {
    const mod = m.get("mod");
    const name = m.get("m")?.text ?? "";
    if (!cryptoMod(mod) || name !== "createHash") return false;
    const algo = stringBody(cryptoArgs(m.get("args"))[0]).toLowerCase();
    return WEAK_HASH.has(algo);
  },
  lexical: /createHash\(\s*["'](md5|sha1)["']/i,
};

export const CRY002: Rule = {
  id: "CRY-002",
  title: "Weak or deprecated cipher",
  severity: "high",
  confidence: "high",
  cwe: "CWE-326",
  category: "Weak cryptography",
  langs: ["js", "ts"],
  semantic: true,
  description:
    "`createCipheriv` runs a broken algorithm (DES/3DES, RC2/RC4, Blowfish) or an ECB mode (identical plaintext blocks produce identical ciphertext), or code " +
    "uses the removed-style `createCipher`, which silently derives a fixed IV. Safe call sites (aes-*-gcm/ccm, non-ECB modes) are not matched.",
  remediation:
    "Use an AEAD cipher with a fresh nonce:\n\n```js\nimport { createCipheriv, randomBytes } from \"node:crypto\";\ncreateCipheriv(\"aes-256-gcm\", key, randomBytes(12));\n```",
  referenceUrl: "https://cwe.mitre.org/data/definitions/326.html",
  query: CRY_QUERY,
  anchor: "m",
  widen: "args",
  predicate: (m) => {
    const mod = m.get("mod");
    const name = m.get("m")?.text ?? "";
    if (!cryptoMod(mod)) return false;
    if (name === "createCipher") return true; // deprecated, derives IV deterministically
    if (name !== "createCipheriv") return false;
    const algo = stringBody(cryptoArgs(m.get("args"))[0]).toLowerCase();
    return WEAK_CIPHER_PREFIXES.some((w) => algo === w || algo.startsWith(w) || algo.includes("-" + w)) || ECB.test(algo);
  },
  lexical: /createCipher(?:iv)?\(\s*["'][^"']*(?:des|rc[24]|blowfish|bf-|ecb)/i,
};

function isStaticIv(iv: import("web-tree-sitter").Node | undefined): boolean {
  if (!iv) return false;
  if (iv.type === "string" || iv.type === "number") return true;
  if (iv.type === "identifier" && /^[A-Z][A-Z0-9_]{1,}$/.test(iv.text)) return true; // FIXED_IV-style constant
  if (iv.type === "call_expression") {
    const fn = iv.childForFieldName("function");
    const arg0 = iv.childForFieldName("arguments")?.namedChild(0);
    if (fn && /^(Buffer\.from|from)$/.test(fn.text.replace(/\s/g, "")) && arg0?.type === "string") return true;
  }
  return false;
}

export const CRY003: Rule = {
  id: "CRY-003",
  title: "Static initialisation vector",
  severity: "medium",
  confidence: "medium",
  cwe: "CWE-1204",
  category: "Weak cryptography",
  langs: ["js", "ts"],
  semantic: true,
  description:
    "`createCipheriv` receives an IV that is a string/number literal, an ALL_CAPS constant, or `Buffer.from(\"…\")` — i.e. identical across encryptions. " +
    "A reused IV under CBC leaks equality of plaintext prefixes and breaks GCM/CCM entirely. Random sources (`crypto.randomBytes`, `getRandomValues`) stay silent.",
  remediation:
    "Generate a fresh random IV per encryption and store it with the ciphertext:\n\n```js\nimport { createCipheriv, randomBytes } from \"node:crypto\";\nconst iv = randomBytes(16);\nconst c = createCipheriv(\"aes-256-cbc\", key, iv);\n```",
  referenceUrl: "https://cwe.mitre.org/data/definitions/1204.html",
  query: CRY_QUERY,
  anchor: "m",
  widen: "args",
  predicate: (m) => {
    const mod = m.get("mod");
    const name = m.get("m")?.text ?? "";
    if (!cryptoMod(mod) || name !== "createCipheriv") return false;
    const argv = cryptoArgs(m.get("args"));
    if (argv.length < 3) return false;
    return isStaticIv(argv[2]);
  },
  lexical: /createCipheriv\([^,]+,[^,]+,\s*(?:Buffer\.from\(\s*["']|[A-Z0-9_]+\s*\))/,
};

const SECRETISH = /(token|secret|nonce|salt|otp|password|passwd|key|csrf|session|code|guid|uuid|verification|auth)/i;

const RANDOM_QUERY = `
(variable_declarator name: (identifier) @nm value: (_) @val)
(assignment_expression left: [(identifier) @al (member_expression property: (property_identifier) @al)] right: (_) @ar)
`;

function usesMathRandom(node: import("web-tree-sitter").Node | undefined): boolean {
  if (!node) return false;
  return hasDescendant(node, (n) => n.type === "member_expression" && /^(Math\.random|globalThis\.Math\.random)$/.test(n.text.replace(/\s/g, "")));
}

export const RND001: Rule = {
  id: "RND-001",
  title: "Math.random used to generate a secret-like value",
  severity: "high",
  confidence: "medium",
  cwe: "CWE-330",
  category: "Weak cryptography",
  langs: ["js", "ts"],
  semantic: true,
  description:
    "A variable whose name implies security material (token, nonce, salt, key, otp, …) is assigned from `Math.random()`, which is not cryptographically " +
    "secure — a few observed outputs let attackers reconstruct the PRNG state. Generic uses (`const roll = Math.random()`) and crypto.randomBytes stay silent.",
  remediation:
    "Use the CSPRNG for anything security-relevant:\n\n```js\nimport { randomBytes } from \"node:crypto\";\nconst token = randomBytes(24).toString(\"base64url\");\n```",
  referenceUrl: "https://cwe.mitre.org/data/definitions/330.html",
  query: RANDOM_QUERY,
  anchor: "nm",
  widen: "val",
  predicate: (m) => {
    const name = m.get("nm")?.text ?? m.get("al")?.text ?? "";
    if (!SECRETISH.test(name)) return false;
    const value = m.get("val") ?? m.get("ar");
    return usesMathRandom(value);
  },
  lexical: /(token|secret|nonce|salt|otp|key|session|code)\w*\s*[:=][^;]*Math\.random\s*\(/i,
};
