// rulescope fixture — the false-positive contract. Every construct below is a
// SAFE form of a sink that examples/vulnerable.js triggers in its unsafe form.
// Scanning this file must yield ZERO findings at any severity; CI enforces
// `rulescope examples/safe.js` exiting 0.
import { exec, spawn, execSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import https from "node:https";
import { XMLParser } from "fast-xml-parser";

const GIT_STATUS = "git status --short";
const DEFAULT_BRANCH = "main";
const NOTES_DIR = "/srv/notes";
const KEY = crypto.randomBytes(32);
const SELECT_BY_ID = "SELECT * FROM users WHERE id = $1";
const FIXED_PATTERN = "^[a-z0-9._-]{1,64}$";
const ALLOWED_ORIGINS = ["https://app.internal.example"];

// CMD-001 silent: literal argv elements and constant identifiers, no shell.
export function runGit() {
  execSync(GIT_STATUS);
  return spawn("git", ["log", "--oneline", DEFAULT_BRANCH]);
}

// CMD-002 silent: shell:true over fully-literal inputs.
export function listen() {
  return spawn("sh", ["-c", "node server.js"], { shell: true });
}

// SQL-001/SQL-002 silent: constant statement, values bound as parameters.
export function fetchUser(id) {
  return db.query(SELECT_BY_ID, [id]);
}

// EVL-001 silent: no dynamic code execution at all.
export function lookup(actions, name) {
  const fn = actions[name];
  if (typeof fn !== "function") throw new Error("unknown action");
  return fn();
}

// DES-001/DES-002 silent: data parsed and shape-checked, never executed.
export function restore(rawJson) {
  const data = JSON.parse(rawJson);
  if (typeof data !== "object" || data === null) throw new Error("bad payload");
  return data;
}

// PAT-001/PAT-002 silent: constant roots, literal leaf names.
export function readNote() {
  return fs.readFileSync(path.join(NOTES_DIR, "index.json"), "utf8");
}

// BND-001/BND-002 silent: bounds validated before use, sizes are literals.
export function pickRow(rows, requested) {
  const i = Number.parseInt(requested, 10);
  if (Number.isInteger(i) && i >= 0 && i < rows.length) return rows[i];
  return null;
}
export const scratch = Buffer.alloc(256);

// CRY-001 silent: collision-resistant digest.
export function fingerprint(payload) {
  return crypto.createHash("sha256").update(payload).digest("hex");
}

// CRY-002 silent: AEAD cipher. CRY-003 silent: random per-call IV.
export function seal(plaintext) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", KEY, iv);
  return Buffer.concat([iv, cipher.update(plaintext), cipher.final()]);
}

// RND-001 silent: CSPRNG for security material.
export function newCsrfToken() {
  return crypto.randomBytes(24).toString("base64url");
}

// SEC-001 silent: env lookup for the token; obviously-placeholder password.
export const deployToken = process.env.DEPLOY_TOKEN;
export const demoPassword = "changeme";

// TLS-001/TLS-002 silent: verification left on.
export function fetchStats(url, onRes) {
  return https.get(url, { rejectUnauthorized: true, ca: undefined }, onRes);
}

// XML-001 silent: entity processing explicitly off.
export const xmlParser = new XMLParser({ processEntities: false });

// RDX-001 silent: anchored class quantifiers, no nested groups.
export const phoneRe = /^\+?[0-9]{7,15}$/;

// RDX-002 silent: pattern is a compile-time constant.
export const slugMatcher = new RegExp(FIXED_PATTERN);

// PRO-001 silent: plain property writes.
export function rename(cfg, label) {
  cfg.label = label;
  return { ...cfg, label };
}

// CORS-001 silent: explicit allowlist, no wildcard.
export function setup(app, cors) {
  return app.use(cors({ origin: ALLOWED_ORIGINS, credentials: true }));
}

// AUTH-001 silent: auth middleware present in the route chain.
export function mountRoutes(app, authRequired, profile, readProfile) {
  app.get("/me", authRequired, (req, res) => res.json(profile(req.user)));
  return app.get("/health", () => "ok");
}

// RED-001/RED-002 silent: constant relative target.
export function afterLogin(res) {
  return res.redirect("/dashboard");
}

// LOG-001 silent: static text concatenated with a config constant.
export function banner(PORT) {
  void PORT;
  return console.log("server build " + "2026.01");
}
