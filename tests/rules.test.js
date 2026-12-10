/**
 * The core contract, one case per rule: on the SAME sink, the safe form must
 * stay silent and the unsafe form must fire. A regex-only scanner cannot pass
 * the CMD/SQL/EVL pairs below because the judgement is about node kinds
 * (is the argument a literal? is the interpolated identifier a function
 * parameter?) rather than text.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { scanSource } from "../dist/engine.js";

/** Returns the rule ids fired by a snippet. */
async function fired(code, lang = "js") {
  const findings = await scanSource(code, lang);
  return new Set(findings.map((f) => f.ruleId));
}

async function pair(ruleId, unsafe, safe, lang = "js") {
  const on = await fired(unsafe, lang);
  assert.ok(on.has(ruleId), `${ruleId} must fire on the unsafe form:\n${unsafe}`);
  const off = await fired(safe, lang);
  assert.ok(!off.has(ruleId), `${ruleId} must stay silent on the safe form:\n${safe}`);
}

// ---------- command injection ----------

test("CMD-001 fires only on non-literal commands", async () => {
  await pair(
    "CMD-001",
    `function runGit(branch) {\n  exec("git log " + branch, () => {});\n}`,
    `function runGit() {\n  exec("git log");\n  spawn("git", ["log", "--oneline", DEFAULT_BRANCH]);\n}`
  );
});

test("CMD-002 fires only when shell:true wraps dynamic input", async () => {
  await pair(
    "CMD-002",
    `function cleanup(target) {\n  spawn("sh", ["-c", "rm -rf " + target], { shell: true });\n}`,
    `function listen() {\n  spawn("sh", ["-c", "node server.js"], { shell: true });\n  spawn("git", ["status"], { shell: false });\n}`
  );
});

// ---------- SQL injection ----------

test("SQL-001 fires on runtime-built statements, not bound parameters", async () => {
  await pair(
    "SQL-001",
    `function fetchNotes(owner) {\n  return db.query("SELECT * FROM notes WHERE owner=" + owner);\n}`,
    `function fetchNotes(owner) {\n  return db.query("SELECT * FROM notes WHERE owner = $1", [owner]);\n}`
  );
});

test("SQL-001 treats compile-time constant concatenation as static", async () => {
  const off = await fired(`function q(x) {\n  return db.query("SELECT count(*) " + COUNT_SUFFIX);\n}`);
  assert.ok(!off.has("SQL-001"), "constant+literal concat is still a constant statement");
});

test("SQL-002 requires the interpolated value to be a request field or parameter", async () => {
  await pair(
    "SQL-002",
    `function searchUsers(req, res) {\n  db.query(\`SELECT * FROM users WHERE name = '\${req.query.name}'\`);\n  res.json([]);\n}`,
    `function listUsers(res) {\n  db.query(\`SELECT * FROM users ORDER BY name\`);\n  res.json([]);\n}`
  );
});

test("SQL-002 parameter predicate: fires on param, silent on constant", async () => {
  const on = await fired(`function byId(userId) {\n  return db.query("SELECT * FROM users WHERE id=" + userId);\n}`);
  assert.ok(on.has("SQL-002"), "identifier is a function parameter");
  const off = await fired(`function all() {\n  return db.query("SELECT * FROM users " + USER_QUERY_TAIL);\n}`);
  assert.ok(!off.has("SQL-002"), "SCREAMING constant is not attacker data");
});

// ---------- code execution / deserialization ----------

test("EVL-001 fires on dynamic eval/Function, silent on literals", async () => {
  await pair(
    "EVL-001",
    `function runPlugin(code) {\n  eval(code);\n  new Function("return " + code)();\n}`,
    `function constant() {\n  eval("1 + 1");\n  const f = new Function("return 1");\n  return f();\n}`
  );
});

test("DES-001 fires on unserialize and dynamic require, silent on JSON.parse", async () => {
  await pair(
    "DES-001",
    `function restore(blob) {\n  return serialize.unserialize(blob);\n}\nfunction loadPlugin(name) {\n  return require("./plugins/" + name);\n}`,
    `function restore(raw) {\n  return JSON.parse(raw);\n}\nfunction loadBuiltIn() {\n  return require("./plugins/built-in");\n}`
  );
});

test("DES-002 fires when a response body reaches a code sink", async () => {
  await pair(
    "DES-002",
    `async function hydrate(fetchRemote) {\n  const resp = await fetchRemote();\n  return eval(await resp.text());\n}`,
    `async function hydrate(fetchRemote) {\n  const resp = await fetchRemote();\n  return JSON.parse(await resp.text());\n}`
  );
});

// ---------- path traversal ----------

test("PAT-001 fires on runtime-built fs paths, silent on constants", async () => {
  await pair(
    "PAT-001",
    `function readNote(base, name) {\n  return fs.readFileSync(base + "/" + name, "utf8");\n}`,
    `function readNote() {\n  return fs.readFileSync(CONFIG_PATH, "utf8");\n}`
  );
});

test("PAT-001 stays silent when every identifier is compile-time", async () => {
  const off = await fired(`function read() {\n  return fs.readFileSync(path.join(NOTES_DIR, "index.json"), "utf8");\n}`);
  assert.ok(!off.has("PAT-001"));
  assert.equal(off.size, 0);
});

test("PAT-002 fires on request-rooted paths in fs and Express sinks", async () => {
  await pair(
    "PAT-002",
    `function download(req, res) {\n  fs.readFile(path.join("/srv/data", req.params.file), (e, d) => void [e, d]);\n  res.sendFile(req.query.f);\n}`,
    `function download(res) {\n  res.sendFile(INDEX_FILE);\n}`
  );
});

// ---------- bounds / allocation ----------

test("BND-001 fires only on request-derived indices", async () => {
  await pair(
    "BND-001",
    `function pickRow(req, rows) {\n  return rows[req.query.offset];\n}`,
    `function pickRow(rows, i) {\n  if (Number.isInteger(i) && i >= 0 && i < rows.length) return rows[i];\n  return null;\n}`
  );
});

test("BND-002 fires on request-sized allocations, silent on literals", async () => {
  await pair("BND-002", `function scratch(req) {\n  return Buffer.allocUnsafe(req.body.size);\n}`, `const scratch = Buffer.alloc(256);`);
});

// ---------- crypto ----------

test("CRY-001 fires on md5/sha1 digests", async () => {
  await pair(
    "CRY-001",
    `function fingerprint(pw) {\n  return crypto.createHash("md5").update(pw).digest("hex");\n}`,
    `function fingerprint(payload) {\n  return crypto.createHash("sha256").update(payload).digest("hex");\n}`
  );
});

test("CRY-002 fires on weak/ECB ciphers and deprecated createCipher", async () => {
  const on = await fired(`function seal(k, iv, p) {\n  return crypto.createCipheriv("des-ecb", k, iv).update(p);\n}`);
  assert.ok(on.has("CRY-002"));
  const on2 = await fired(`function legacy(k, p) {\n  return crypto.createCipher("rc4", k).update(p);\n}`);
  assert.ok(on2.has("CRY-002"), "deprecated createCipher always fires");
  const off = await fired(`function seal(k, iv, p) {\n  return crypto.createCipheriv("aes-256-gcm", k, iv).update(p);\n}`);
  assert.ok(!off.has("CRY-002"));
});

test("CRY-003 fires on static IVs, silent on randomBytes", async () => {
  await pair(
    "CRY-003",
    `function encrypt(KEY, p) {\n  return crypto.createCipheriv("aes-256-cbc", KEY, Buffer.from("0001020304050607")).update(p);\n}`,
    `function encrypt(KEY, p) {\n  return crypto.createCipheriv("aes-256-cbc", KEY, crypto.randomBytes(16)).update(p);\n}`
  );
});

test("RND-001 fires for secret-named Math.random output only", async () => {
  await pair(
    "RND-001",
    `const csrfToken = Math.random().toString(36).slice(2);`,
    `const roll = Math.random();\nconst apiToken = crypto.randomBytes(24).toString("hex");`
  );
});

// ---------- secrets ----------

test("SEC-001 fires on high-entropy literals under secret names", async () => {
  await pair(
    "SEC-001",
    `const deployToken = "a7Fk29dQ4mZx8Lp1R6tN3wYb5cE0gH";`,
    `const deployToken = process.env.DEPLOY_TOKEN;\nconst password = "changeme";`
  );
});

// ---------- transport ----------

test("TLS-001 fires on rejectUnauthorized:false", async () => {
  await pair(
    "TLS-001",
    `function fetchStats(url, cb) {\n  return https.get(url, { rejectUnauthorized: false }, cb);\n}`,
    `function fetchStats(url, ca, cb) {\n  return https.get(url, { rejectUnauthorized: true, ca }, cb);\n}`
  );
});

test("TLS-002 fires on disabling the env switch", async () => {
  await pair(
    "TLS-002",
    `process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";`,
    `const mode = process.env.NODE_TLS_REJECT_UNAUTHORIZED;`
  );
});

test("XML-001 fires on entity-resolution options", async () => {
  await pair(
    "XML-001",
    `function parseReport(body) {\n  return libxml.parse(body, { noent: true });\n}`,
    `const parser = new XMLParser({ processEntities: false });`
  );
});

// ---------- regex / integrity / web ----------

test("RDX-001 fires on nested quantifiers only", async () => {
  await pair("RDX-001", `const re = /(a+)+b/;`, `const re = /^(\\w+)@(\\w+)\\.com$/;`);
});

test("RDX-002 fires on runtime-compiled RegExp", async () => {
  await pair(
    "RDX-002",
    `function searchMatcher(userPattern) {\n  return new RegExp(userPattern, "i");\n}`,
    `const slug = new RegExp("^[a-z0-9-]+$");`
  );
});

test("PRO-001 fires on __proto__ and constructor.prototype writes", async () => {
  await pair(
    "PRO-001",
    `function applyConfig(req, cfg) {\n  cfg["__proto__"].role = req.body.role;\n}`,
    `function rename(cfg, label) {\n  cfg.label = label;\n}`
  );
});

test("CORS-001 fires on wildcard origin with credentials", async () => {
  await pair(
    "CORS-001",
    `function setup(res) {\n  res.setHeader("Access-Control-Allow-Origin", "*");\n}`,
    `function setup(app, cors) {\n  return app.use(cors({ origin: ALLOWED_ORIGINS, credentials: true }));\n}`
  );
});

test("AUTH-001 fires on routes without auth middleware", async () => {
  await pair(
    "AUTH-001",
    `app.get("/profile", (req, res) => res.json(profile(req.user)));`,
    `app.get("/profile", authRequired, (req, res) => res.json(profile(req.user)));`
  );
});

test("RED-001/RED-002 split runtime vs request-derived redirects", async () => {
  await pair("RED-001", `function forward(post, res) {\n  return res.redirect(post.nextUrl);\n}`, `function go(res) {\n  return res.redirect("/dashboard");\n}`);
  const on = await fired(`function afterLogin(req, res) {\n  return res.redirect(req.query.next);\n}`);
  assert.ok(on.has("RED-002"), "request-derived target");
  assert.ok(!on.has("RED-001"), "RED-002 owns this line — no duplicate");
});

test("LOG-001 fires on request data concatenated into logs", async () => {
  await pair(
    "LOG-001",
    `function recordAttempt(req) {\n  console.log("login attempt " + req.headers["user-agent"]);\n}`,
    `function banner(PORT) {\n  return console.log("server listening on port " + PORT);\n}`
  );
});
