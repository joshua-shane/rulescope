// rulescope fixture — INTENTIONALLY VULNERABLE code. Every rule in docs/RULES.md
// must fire on at least one line below; the CI coverage gate enforces that.
// examples/safe.js is the paired false-positive contract. This file is never
// executed — it exists to be scanned.
import { exec, spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import https from "node:https";
import serialize from "node-serialize";
import { XMLParser } from "fast-xml-parser";
import libxml from "libxmljs";

const app = {
  get: (p, ...h) => void [p, h],
  post: (p, ...h) => void [p, h],
  put: (p, ...h) => void [p, h],
  use: (p, ...h) => void [p, h],
};
const db = { query: (sql, params) => void [sql, params] };

// -- CMD-001: exec-family call whose command is built from a function parameter.
export function runGit(branch) {
  exec("git log " + branch, () => {});
}

// -- CMD-002: shell:true plus a dynamically assembled argv.
export function cleanup(target) {
  spawn("sh", ["-c", "rm -rf " + target], { shell: true });
}

// -- SQL-001: statement assembled with + (identifier is a parameter).
export function fetchNotes(owner) {
  return db.query("SELECT * FROM notes WHERE owner=" + owner);
}

// -- SQL-002: request field interpolated straight into a template literal.
export function searchUsers(req, res) {
  db.query(`SELECT * FROM users WHERE name = '${req.query.name}'`);
  res.json([]);
}

// -- EVL-001: dynamic code execution with runtime values.
export function runPlugin(code) {
  eval(code);
  new Function("return " + code)();
}

// -- DES-001: object graph revived from an untrusted payload; dynamic require.
export function restore(blob) {
  return serialize.unserialize(blob);
}
export function loadPlugin(name) {
  return require("./plugins/" + name);
}

// -- DES-002: response body fed to a code-execution sink.
export async function hydrate(fetchRemote) {
  const resp = await fetchRemote();
  return eval(await resp.text());
}

// -- PAT-001: fs path built from runtime values (not directly request-rooted).
export function readNote(NOTES, name) {
  return fs.readFileSync(NOTES + "/" + name, "utf8");
}

// -- PAT-002: request field reaching a file sink directly.
export function download(req, res) {
  fs.readFile(path.join("/srv/data", req.params.file), (err, data) => void [err, data]);
  res.sendFile(req.query.f);
}

// -- BND-001: request value used as an array index with no bounds check.
export function pickRow(req, rows) {
  return rows[req.query.offset];
}

// -- BND-002: allocation sized straight from a request body field.
export function scratch(req) {
  return Buffer.allocUnsafe(req.body.size);
}

// -- CRY-001: broken hash digest.
export function fingerprint(password) {
  return crypto.createHash("md5").update(password).digest("hex");
}

// -- CRY-002: broken cipher (weak algorithm in ECB mode).
export function seal(secretKey, ivBuf, plaintext) {
  const cipher = crypto.createCipheriv("des-ecb", secretKey, ivBuf);
  return cipher.update(plaintext, "utf8", "hex") + cipher.final("hex");
}

// -- CRY-003: IV that never changes across encryptions.
export function encryptFixedIv(KEY, plaintext) {
  const c = crypto.createCipheriv("aes-256-gcm", KEY, Buffer.from("000102030405060708090a0b"));
  return c.update(plaintext) + c.final();
}

// -- RND-001: Math.random minting a security token.
export const csrfToken = Math.random().toString(36).slice(2);

// -- SEC-001: credential literal under a secret-ish name.
export const deployToken = "a7Fk29dQ4mZx8Lp1R6tN3wYb5cE0gH";
const serviceConfig = { apiKey: "ZmFrZS1rZXktZm9yLXNjYW4tb25seS1ub3QtY3JlZA" };
export const SERVICE_CFG = serviceConfig;

// -- TLS-001: per-connection certificate verification disabled.
export function fetchStats(url, onRes) {
  https.get(url, { rejectUnauthorized: false }, onRes);
}

// -- TLS-002: verification disabled process-wide.
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";

// -- XML-001: entity resolution switched on for parser libraries.
export function parseReport(body) {
  return libxml.parse(body, { noent: true });
}
export const xmlCfg = new XMLParser({ resolveEntities: true });

// -- RDX-001: regex literal with a nested quantifier.
export const phoneRe = /^(\d+\.\d+)+$/;

// -- RDX-002: pattern compiled from request data.
export function searchMatcher(req) {
  return new RegExp(req.query.pattern, "i");
}

// -- PRO-001: writes through __proto__ reach every object in the realm.
export function applyConfig(req, cfg, payload) {
  cfg["__proto__"].role = req.body.role;
  cfg.constructor.prototype.admin = true;
  return payload;
}

// -- CORS-001: wildcard origin with credentials.
export function setup(app2, cors2, req2, res2) {
  app2.use(cors2({ origin: true, credentials: true }));
  res2.setHeader("Access-Control-Allow-Origin", "*");
}

// -- AUTH-001: mutating route registered without any auth middleware.
app.post("/admin/backup", (req, res) => res.json(readNote("/srv", req.body.target)));

// -- RED-001: redirect target from a runtime value (not directly a request field).
export function forward(post, res) {
  res.redirect(post.nextUrl);
}

// -- RED-002: `?next=` taken straight from the query string.
export function afterLogin(req, res) {
  res.redirect(req.query.next);
}

// -- LOG-001: request data concatenated into the audit log.
export function recordAttempt(req) {
  console.log("login attempt from " + req.headers["user-agent"]);
}
