import type { Node as TNode } from "web-tree-sitter";
import type { Rule } from "../types.js";
import { dotted, hasDescendant, hasDynamic, isLiteralish, pairValue, stringBody } from "../ast.js";
import { args, containsRequest, isRuntimeValue } from "./common.js";

const TLS_QUERY = `
(pair key: [(property_identifier) @k (string) @k] value: (_) @v)
`;

function keyName(k: TNode | undefined): string {
  if (!k) return "";
  return k.type === "string" ? stringBody(k) : k.text;
}

export const TLS001: Rule = {
  id: "TLS-001",
  title: "TLS certificate verification disabled",
  severity: "high",
  confidence: "high",
  cwe: "CWE-295",
  category: "Transport security",
  langs: ["js", "ts"],
  semantic: true,
  description:
    "An options object literal sets `rejectUnauthorized: false` (https.request, axios, fetch agents, ws…). Any party on the network can then impersonate " +
    "the remote server; the name+value pair is read from the AST, so it survives renames of the enclosing options variable.",
  remediation:
    "Remove the override; pin an internal CA bundle explicitly if the default store misses your issuer:\n\n```js\nhttps.request(url, { ca: fs.readFileSync(\"internal-ca.pem\") }, cb);\n```",
  referenceUrl: "https://cwe.mitre.org/data/definitions/295.html",
  query: TLS_QUERY,
  anchor: "k",
  predicate: (m) => keyName(m.get("k")) === "rejectUnauthorized" && m.get("v")?.type === "false",
  lexical: /rejectUnauthorized\s*:\s*false/i,
};

export const TLS002: Rule = {
  id: "TLS-002",
  title: "Global TLS verification disabled via environment",
  severity: "high",
  confidence: "high",
  cwe: "CWE-295",
  category: "Transport security",
  langs: ["js", "ts"],
  semantic: true,
  description:
    "`process.env.NODE_TLS_REJECT_UNAUTHORIZED` is assigned a disabling value in code. Unlike TLS-001 this switches off verification for every outbound " +
    "connection in the process — including ones written later or inside dependencies.",
  remediation:
    "Delete the assignment; configure CA certificates per client instead:\n\n```js\n// remove this line entirely\n// process.env.NODE_TLS_REJECT_UNAUTHORIZED = \"0\";\n```",
  referenceUrl: "https://cwe.mitre.org/data/definitions/295.html",
  query: `
(assignment_expression
  left: (member_expression property: (property_identifier) @p)
  right: (_) @val)
`,
  anchor: "p",
  predicate: (m) => {
    if (m.get("p")?.text !== "NODE_TLS_REJECT_UNAUTHORIZED") return false;
    const v = m.get("val");
    if (!v) return false;
    const raw = v.type === "string" ? stringBody(v) : v.text;
    return /^(0|false)$/i.test(raw.trim());
  },
  lexical: /NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?(0|false)/,
};

const XXE_KEYS = new Set(["noent", "resolveentities", "xmlentities", "externalentities", "resolveexternalentities", "processentities", "dtdparsing", "entitiestable"]);

export const XML001: Rule = {
  id: "XML-001",
  title: "XML parser configured to resolve entities (XXE)",
  severity: "high",
  confidence: "medium",
  cwe: "CWE-611",
  category: "Transport security",
  langs: ["js", "ts"],
  semantic: true,
  description:
    "An options literal enables external-entity handling (`noent: true` for libxmljs, `xmlEntities`/`resolveEntities` for other parsers). With untrusted " +
    "XML that allows file disclosure via ENTITY expansion and SSRF. Safe defaults (`false`, or options without entity keys) are silent.",
  remediation:
    "Keep entity resolution off and validate input shape:\n\n```js\nimport { XMLParser } from \"fast-xml-parser\";\nnew XMLParser({ processEntities: false });\n```",
  referenceUrl: "https://cwe.mitre.org/data/definitions/611.html",
  query: `
(pair key: [(property_identifier) @k (string) @k] value: (_) @v)
`,
  anchor: "k",
  predicate: (m) => {
    const k = keyName(m.get("k")).toLowerCase();
    if (!XXE_KEYS.has(k)) return false;
    const v = m.get("v");
    if (!v) return false;
    if (v.type === "true") return true;
    // dtdProcessing: "parse" style string enablers.
    return v.type === "string" && /^(parse|include|yes)$/i.test(stringBody(v));
  },
  lexical: /\b(noent|xmlEntities|resolveEntities|externalEntities|processEntities)\s*:\s*true/,
};

/** Structural ReDoS smells inside a regex *pattern text*. */
export function redosSmell(pattern: string): boolean {
  // Nested quantifiers: a quantified atom inside a group closed directly onto
  // another quantifier — (a+)+, (\d*)*, (x+){2,}. The quantifier must follow
  // the group immediately, so /(\w+)\s+/ (quantifier after the group, not on
  // it) does not qualify.
  if (/\((?:[^()\\]|\\.)*[*+]\)[*+{]/.test(pattern)) return true;
  // Overlapping alternatives in a quantified group: (a|ab)*, (.|x)+, (.*|b)+.
  const groupRe = /\(([^()]*\|[^()]*)\)[*+]/g;
  let g: RegExpExecArray | null;
  while ((g = groupRe.exec(pattern)) !== null) {
    const parts = g[1].split("|");
    if (parts.some((a) => parts.some((b) => a !== b && (a.startsWith(b) || b.startsWith(a))))) return true;
    if (parts.some((p) => /\.\s*[*+]/.test(p))) return true;
  }
  return false;
}

export const RDX001: Rule = {
  id: "RDX-001",
  title: "Regex literal with catastrophic backtracking shape",
  severity: "medium",
  confidence: "medium",
  cwe: "CWE-1333",
  category: "Denial of service",
  langs: ["js", "ts"],
  semantic: true,
  description:
    "A regex literal contains a nested quantifier — `(a+)+`, `([a-z]+)*`, `(.*)*` — the classic catastrophic-backtracking shape: crafted near-matching input " +
    "makes the engine exponential. The check runs on the `regex_pattern` node extracted from the tree, not on the whole source line.",
  remediation:
    "Flatten the quantifiers or anchor alternatives:\n\n```js\nconst re = /^([a-z0-9._%+-]+)@([a-z0-9.-]+)\\.[a-z]{2,}$/i;\n```",
  referenceUrl: "https://cwe.mitre.org/data/definitions/1333.html",
  query: `
(regex pattern: (regex_pattern) @pat)
`,
  anchor: "pat",
  predicate: (m) => redosSmell(m.get("pat")?.text ?? ""),
  lexical: /\/(?:[^/\\\n]|\\.)*\((?:[^()\\\n]|\\.)*[*+]\)[*+{]/,
};

export const RDX002: Rule = {
  id: "RDX-002",
  title: "RegExp compiled from runtime input",
  severity: "medium",
  confidence: "low",
  cwe: "CWE-625",
  category: "Denial of service",
  langs: ["js", "ts"],
  semantic: true,
  description:
    "`new RegExp(variableOrExpression)` builds a matcher at runtime. The pattern text is then attacker data: both catastrophic-backtracking DoS and ReDoS-" +
    "style bypasses of the matching logic itself become possible. Literal patterns are silent.",
  remediation:
    "Compile patterns at module load from literals, or validate before constructing:\n\n```js\nconst SAFE = /^[a-z0-9._-]{1,64}$/;\nif (!SAFE.test(userPattern)) throw new Error(\"rejected pattern\");\n```",
  referenceUrl: "https://cwe.mitre.org/data/definitions/625.html",
  query: `
(new_expression
  constructor: (identifier) @ctor
  arguments: (arguments (_) @src))
`,
  anchor: "src",
  predicate: (m) => m.get("ctor")?.text === "RegExp" && !!m.get("src") && !isLiteralish(m.get("src")) && isRuntimeValue(m.get("src")),

  lexical: /new RegExp\s*\(\s*[A-Za-z_$]/,
};

const POLLUTE_QUERY = `
(assignment_expression left: (_) @lhs right: (_) @rhs)
`;

function lhsPollutes(lhs: TNode | undefined): boolean {
  if (!lhs) return false;
  const d = dotted(lhs);
  if (/(^|\.)__proto__(\.|\[|$)/.test(d)) return true;
  if (d.includes(".constructor.") && d.includes(".prototype")) return true;
  if (/(^|\.)prototype(\.|\[|$)/.test(d) && lhs.type === "subscript_expression") return true;
  // obj[attackerKey] = anything — the key itself is the pollution vector.
  if (lhs.type === "subscript_expression") {
    const idx = lhs.childForFieldName("index");
    if (idx && containsRequest(idx)) return true;
  }
  return false;
}

export const PRO001: Rule = {
  id: "PRO-001",
  title: "Prototype pollution write",
  severity: "high",
  confidence: "high",
  cwe: "CWE-1321",
  category: "Integrity",
  langs: ["js", "ts"],
  semantic: true,
  description:
    "An assignment writes through `__proto__` or `constructor.prototype` (dotted or computed), or indexes with a request-derived key " +
    "(`obj[req.body.k] = v`). One such write reaches every object in the realm — property checks, merge helpers, and template guards all inherit it.",
  remediation:
    "Freeze prototypes at startup and reject dangerous keys before assigning:\n\n```js\nconst SAFE_KEY = /^(?!(__proto__|constructor|prototype)$)[A-Za-z0-9_]+$/;\nif (SAFE_KEY.test(k)) target[k] = v;\n```",
  referenceUrl: "https://cwe.mitre.org/data/definitions/1321.html",
  query: POLLUTE_QUERY,
  anchor: "lhs",
  widen: "rhs",
  predicate: (m) => lhsPollutes(m.get("lhs")),
  lexical: /(?:\.|\[\s*["'])__proto__|\bconstructor\.prototype\b/,
};

const ORIGIN_HEADERS = /^(access-control-allow-origin|origin)$/i;

export const CORS001: Rule = {
  id: "CORS-001",
  title: "Permissive CORS policy",
  severity: "medium",
  confidence: "medium",
  cwe: "CWE-942",
  category: "Web framework",
  langs: ["js", "ts"],
  semantic: true,
  description:
    "Either `res.setHeader(\"Access-Control-Allow-Origin\", \"*\")` or a cors-options literal `origin: \"*\"` / `origin: true` with `credentials: true`. " +
    "Wildcard-plus-credentials lets any site make authenticated cross-origin reads.",
  remediation:
    "Compare the Origin header against an explicit allowlist:\n\n```js\nconst ALLOW = new Set([\"https://app.internal.example\"]);\nif (ALLOW.has(req.headers.origin)) res.setHeader(\"Access-Control-Allow-Origin\", req.headers.origin);\n```",
  referenceUrl: "https://cwe.mitre.org/data/definitions/942.html",
  query: `
(pair key: [(property_identifier) @k (string) @k] value: (_) @v)
(call_expression
  function: (member_expression property: (property_identifier) @cm)
  arguments: (arguments) @args)
`,
  anchor: "k",
  predicate: (m) => {
    const cm = m.get("cm");
    if (cm) {
      if (cm.text !== "setHeader") return false;
      const a = args(m);
      return a.length >= 2 && ORIGIN_HEADERS.test(stringBody(a[0])) && stringBody(a[1]) === "*";
    }
    const k = keyName(m.get("k"));
    const v = m.get("v");
    if (!v) return false;
    if (k === "Access-Control-Allow-Origin" && stringBody(v) === "*") return true;
    if (k === "origin" || k === '"origin"') {
      const star = v.type === "string" && stringBody(v) === "*";
      const echo = v.type === "true";
      if (!star && !echo) return false;
      // credentials:true turns wildcard into an authenticated-data leak.
      const parentObj = v.parent?.type === "pair" ? v.parent.parent : undefined;
      const creds = pairValue(parentObj ?? undefined, "credentials");
      return !!creds && creds.type === "true";
    }
    return false;
  },
  lexical: /Access-Control-Allow-Origin["']?\s*[,:]\s*["']?\*|origin\s*:\s*(?:true|["']\*["'])/,
};

const ROUTE_METHODS = new Set(["get", "post", "put", "patch", "delete", "all"]);
const AUTHISH = /(auth|guard|permission|restrict|verified|session|require|authorize|islogged|authenticate)/i;

function looksLikeHandler(n: TNode): boolean {
  return n.type === "arrow_function" || n.type === "function_expression" || n.type === "function" || n.type === "function_declaration";
}

export const AUTH001: Rule = {
  id: "AUTH-001",
  title: "Route registered without auth middleware",
  severity: "medium",
  confidence: "low",
  cwe: "CWE-306",
  category: "Web framework",
  langs: ["js", "ts"],
  semantic: true,
  description:
    "An Express-style route (`app.get(path, handler)`) registers a handler with no preceding middleware argument whose name suggests authentication. " +
    "This is pattern-local by design: a middleware named elsewhere, or auth inside the handler body, still trips it — tune with `--exclude-rule AUTH-001` " +
    "or suppress per line if your auth model is centralised.",
  remediation:
    "Put the auth middleware in the route chain:\n\n```js\napp.get(\"/profile\", requireAuth, (req, res) => res.json(profile(req.user)));\n```",
  referenceUrl: "https://cwe.mitre.org/data/definitions/306.html",
  query: `
(call_expression
  function: (member_expression object: (identifier) @app property: (property_identifier) @verb)
  arguments: (arguments) @args)
`,
  anchor: "verb",
  widen: "args",
  predicate: (m) => {
    const app = m.get("app");
    const verb = m.get("verb")?.text ?? "";
    if (!ROUTE_METHODS.has(verb) || !app || !/^(app|router|api|server)$/i.test(app.text)) return false;
    const a = args(m);
    if (a.length < 2 || !a[0] || a[0].type !== "string") return false;
    const middle = a.slice(1);
    const handler = middle[middle.length - 1];
    if (!handler || !looksLikeHandler(handler)) return false;
    const middleware = middle.slice(0, -1);
    if (middleware.some((x) => AUTHISH.test(x.text))) return false;
    // Handler must touch req/res to be a real route handler (skip health-style probes).
    return hasDescendant(handler, (n) => n.type === "identifier" && /^(req|request|res|response)$/i.test(n.text));
  },
  lexical: /\b(?:app|router)\.(get|post|put|patch|delete)\s*\(\s*["'][^"']+["']\s*,\s*\(?req/,
};

const REDIRECT_QUERY = `
(call_expression
  function: (member_expression object: (_) @res property: (property_identifier) @m)
  arguments: (arguments (_) @url))
`;

function responseReceiver(res: TNode | undefined): boolean {
  if (!res) return false;
  const root = res.type === "identifier" ? res.text : dotted(res).split(".")[0];
  return /^(res|response)$/i.test(root);
}

export const RED001: Rule = {
  id: "RED-001",
  title: "Open redirect from runtime value",
  severity: "medium",
  confidence: "medium",
  cwe: "CWE-601",
  category: "Web framework",
  langs: ["js", "ts"],
  semantic: true,
  description:
    "`res.redirect` receives a runtime-built target. A full URL (`https://evil.example`) or scheme-relative (`//evil.example`) sends the user off-site with " +
    "your application's credibility behind them. Literal paths are silent; request-field targets escalate to RED-002.",
  remediation:
    "Resolve the target and reject off-site destinations:\n\n```js\nconst to = new URL(next, \"https://app.internal.example\");\nres.redirect(to.origin === \"https://app.internal.example\" ? to.pathname : \"/\");\n```",
  referenceUrl: "https://cwe.mitre.org/data/definitions/601.html",
  query: REDIRECT_QUERY,
  anchor: "m",
  widen: "url",
  predicate: (m) => {
    if (!responseReceiver(m.get("res")) || m.get("m")?.text !== "redirect") return false;
    const url = m.get("url");
    if (!url || isLiteralish(url)) return false;
    return !containsRequest(url); // RED-002 owns request-derived targets
  },
  lexical: /\bres\.(?:redirect|location)\s*\(\s*[A-Za-z_$]/,
};

export const RED002: Rule = {
  id: "RED-002",
  title: "Redirect target taken straight from request data",
  severity: "high",
  confidence: "high",
  cwe: "CWE-601",
  category: "Web framework",
  langs: ["js", "ts"],
  semantic: true,
  description:
    "The redirect target is a `req.query`/`req.body`/`req.params` access — the canonical `?next=` phishing vector, where the attacker's URL is one click " +
    "from a trusted domain. Detected by walking the target expression's member chain to its request root in the tree.",
  remediation:
    "Validate against an allowlist of known destinations:\n\n```js\nconst NEXT = { home: \"/\", orders: \"/orders\" };\nres.redirect(NEXT[req.query.next] ?? \"/\");\n```",
  referenceUrl: "https://cwe.mitre.org/data/definitions/601.html",
  query: REDIRECT_QUERY,
  anchor: "m",
  widen: "url",
  predicate: (m) => responseReceiver(m.get("res")) && m.get("m")?.text === "redirect" && containsRequest(m.get("url")),
  lexical: /\bres\.(?:redirect|location)\s*\(\s*req\./,
};

const LOG_METHODS = new Set(["log", "info", "warn", "error", "debug", "trace"]);

export const LOG001: Rule = {
  id: "LOG-001",
  title: "User input concatenated into log output",
  severity: "low",
  confidence: "medium",
  cwe: "CWE-117",
  category: "Web framework",
  langs: ["js", "ts"],
  semantic: true,
  description:
    "A console/logger call interpolates request-controlled text into a concatenated message. Carriage returns and newlines in that data forge extra log " +
    "entries (CRLF injection), poisoning the audit trail that incident response trusts. Static text and structured `logger.info({ … })` fields are silent.",
  remediation:
    "Log structured fields, or strip control characters before interpolation:\n\n```js\nlogger.info(\"login\", { ua: String(req.headers[\"user-agent\"] ?? \"\").replace(/[\\r\\n]/g, \"\") });\n```",
  referenceUrl: "https://cwe.mitre.org/data/definitions/117.html",
  query: `
(call_expression
  function: (member_expression object: (_) @lg property: (property_identifier) @m)
  arguments: (arguments) @args)
`,
  anchor: "m",
  widen: "args",
  predicate: (m) => {
    const lg = m.get("lg");
    if (!lg) return false;
    const root = lg.type === "identifier" ? lg.text : dotted(lg).split(".")[0];
    if (!/^(console|logger|log)$/i.test(root)) return false;
    if (!LOG_METHODS.has(m.get("m")?.text ?? "")) return false;
    return args(m).some((a) => containsRequest(a) && hasDynamic(a) && !isLiteralish(a));
  },
  lexical: /(?:console|logger)\.(?:log|info|warn|error)\s*\([^)]*\breq\.(?:body|query|params|headers)/,
};
