import type { Node as TNode } from "web-tree-sitter";
import type { Match, Rule } from "../types.js";
import { dotted, enclosingParams, field, hasDynamic, isLiteralish, isTaintedConcat, named } from "../ast.js";
import { args, containsRequest, containsResponse, isRuntimeValue } from "./common.js";

const EXEC_METHODS = new Set(["exec", "execSync", "spawn", "spawnSync", "execFile", "execFileSync"]);

/** Matches both `cp.exec(...)` (member) and bare `exec(...)` (imported). */
const EXEC_QUERY = `
(call_expression
  function: (member_expression object: (_) @mod property: (property_identifier) @m)
  arguments: (arguments) @args)
(call_expression
  function: (identifier) @m
  arguments: (arguments) @args)
`;

function hasShellTrue(m: Match): boolean {
  for (const a of args(m)) {
    if (a.type !== "object") continue;
    for (const pair of named(a).filter((c) => c.type === "pair")) {
      const key = field(pair, "key");
      const val = field(pair, "value");
      if (key && (key.text === "shell" || key.text === '"shell"' || key.text === "'shell'") && val?.text === "true") return true;
    }
  }
  return false;
}

/** True when the command text or (for argv calls) the argv array carries runtime values. */
function dynamicCommandLine(m: Match): boolean {
  const a = args(m);
  if (a.length === 0) return false;
  if (isRuntimeValue(a[0])) return true;
  const argv = a[1];
  if (argv && argv.type === "array") return argv.namedChildren.some((el) => el !== null && hasDynamic(el) && !isLiteralish(el) && isRuntimeValue(el));
  return false;
}

export const CMD001: Rule = {
  id: "CMD-001",
  title: "Command executed with non-literal input",
  severity: "high",
  confidence: "medium",
  cwe: "CWE-78",
  category: "Command injection",
  langs: ["js", "ts"],
  semantic: true,
  description:
    "A child_process execution method (exec/spawn/execFile and sync variants) receives a command or argv built from a runtime value — an identifier, " +
    "member access, template interpolation, or concatenation. If any part can be influenced by a user, an attacker controls the command line. " +
    "Plain string-literal commands and SCREAMING_CASE constants stay silent, so does `spawn(\"git\", [\"log\"])` with an all-literal argv.",
  remediation:
    "Prefer `spawn` with a fixed argv array, or validate the dynamic part against a strict allowlist before it reaches the call:\n\n" +
    "```js\nimport { spawn } from \"node:child_process\";\nconst ok = /^[a-z0-9-]{1,40}$/.test(ref);\nif (!ok) throw new Error(\"bad ref\");\nspawn(\"git\", [\"log\", ok ? ref : \"main\"]);\n```",
  referenceUrl: "https://cwe.mitre.org/data/definitions/78.html",
  query: EXEC_QUERY,
  anchor: "m",
  widen: "args",
  predicate: (m) => {
    const name = m.get("m")?.text ?? "";
    if (!EXEC_METHODS.has(name)) return false;
    const mod = m.get("mod");
    if (mod) {
      // Qualified calls must be rooted in a child_process-ish receiver, or a
      // variable named cp/child_process — but not unrelated `re.exec` objects.
      const root = mod.type === "identifier" ? mod.text : dotted(mod).split(".")[0];
      if (!/^(cp|child_process|childProcess|execa|proc|processes)$/i.test(root)) return false;
    }
    if (hasShellTrue(m)) return false; // CMD-002 owns shell-enabled calls.
    return dynamicCommandLine(m);
  },
  lexical: /\b(?:cp|child_process|execa)\.(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\(/,
};

export const CMD002: Rule = {
  id: "CMD-002",
  title: "Shell enabled for dynamically built command",
  severity: "critical",
  confidence: "high",
  cwe: "CWE-78",
  category: "Command injection",
  langs: ["js", "ts"],
  semantic: true,
  description:
    "A child_process call runs with `shell: true` while the command (or an argv element) is built from a runtime value. With a shell in the loop every " +
    "metacharacter (`;`, `|`, `&&`, backtick, `$()`) becomes a command separator, so this is command injection by construction, not by accident. " +
    "Literal commands under shell:true are not reported here.",
  remediation:
    "Drop `shell: true` and pass argv elements to `spawn`:\n\n```js\nimport { spawn } from \"node:child_process\";\nspawn(\"git\", [\"log\", \"--oneline\", ref], { shell: false });\n```",
  referenceUrl: "https://cwe.mitre.org/data/definitions/78.html",
  query: EXEC_QUERY,
  anchor: "m",
  widen: "args",
  predicate: (m) => {
    const name = m.get("m")?.text ?? "";
    if (!EXEC_METHODS.has(name)) return false;
    const mod = m.get("mod");
    if (mod) {
      const root = mod.type === "identifier" ? mod.text : dotted(mod).split(".")[0];
      if (!/^(cp|child_process|childProcess|execa|proc|processes)$/i.test(root)) return false;
    }
    return hasShellTrue(m) && dynamicCommandLine(m);
  },
  lexical: /\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\([^)]*\bshell\s*:\s*true/,
};

const QUERY_METHODS = new Set(["query", "execute", "raw", "all", "run", "get", "prepare"]);

/** Receiver names that make bare `all(...)`/`get(...)` credible DB calls. */
const DB_RECEIVERS = /^(db|conn|connection|client|pool|stmt|sequelize|knex|mysql|pg)$/i;

function dbStatement(m: Match): TNode | null {
  const name = m.get("m")?.text ?? "";
  if (!QUERY_METHODS.has(name)) return null;
  const mod = m.get("mod");
  if (mod) {
    const d = mod.type === "identifier" ? mod.text : dotted(mod);
    const root = d.split(".")[0];
    if ((name === "get" || name === "all" || name === "run") && !DB_RECEIVERS.test(root)) return null;
  }
  const a = args(m);
  const stmt = a[0];
  if (!stmt || isLiteralish(stmt)) return null;
  return stmt;
}

export const SQL001: Rule = {
  id: "SQL-001",
  title: "SQL string built at runtime",
  severity: "high",
  confidence: "medium",
  cwe: "CWE-89",
  category: "SQL injection",
  langs: ["js", "ts"],
  semantic: true,
  description:
    "A database query method receives its statement as a string assembled at runtime — concatenation, `${…}` interpolation, or a non-constant variable. " +
    "SQL that changes shape after parsing begins is injection: values become syntax. Constant statements with bound parameters are silent.",
  remediation:
    "Keep the statement a compile-time constant and bind values through placeholders:\n\n```js\ndb.query(\"SELECT * FROM users WHERE email = $1\", [email]);\n```",
  referenceUrl: "https://cwe.mitre.org/data/definitions/89.html",
  query: `
(call_expression
  function: (member_expression property: (property_identifier) @m)
  arguments: (arguments) @args)
(call_expression
  function: (identifier) @m
  arguments: (arguments) @args)
`,
  anchor: "m",
  widen: "args",
  predicate: (m) => {
    // Statement is runtime-assembled: concatenation, interpolation with real
    // data, or a non-constant variable. Constants and bound params stay silent.
    const stmt = dbStatement(m);
    return !!stmt && isRuntimeValue(stmt);
  },
  lexical: /\.(?:query|execute|raw)\s*\(\s*[`"][^`"]*[+]\s*\w/,
};

export const SQL002: Rule = {
  id: "SQL-002",
  title: "Request- or parameter-derived value interpolated into SQL",
  severity: "critical",
  confidence: "high",
  cwe: "CWE-89",
  category: "SQL injection",
  langs: ["js", "ts"],
  semantic: true,
  description:
    "Stronger than SQL-001: the value interpolated into the query is provably a function parameter or a request field (`req.query`, `req.body`, `req.params`). " +
    "Dynamic data reaches SQL syntax with no binder in between — the textbook injection path, detected by walking the enclosing function's parameter list.",
  remediation:
    "Bind the value instead of formatting it into the string:\n\n```js\napp.get(\"/u\", (req, res) => db.query(\"SELECT * FROM users WHERE id = $1\", [req.query.id]));\n```",
  referenceUrl: "https://cwe.mitre.org/data/definitions/89.html",
  query: `
(call_expression
  function: (member_expression property: (property_identifier) @m)
  arguments: (arguments) @args)
`,
  anchor: "m",
  widen: "args",
  predicate: (m) => {
    const stmt = dbStatement(m);
    if (!stmt || !isTaintedConcat(stmt)) return false;
    if (containsRequest(stmt)) return true;
    const params = enclosingParams(stmt);
    if (params.size === 0) return false;
    // Every interpolated identifier/expression root must resolve to a parameter
    // of an enclosing function — that is the semantic step a regex cannot take.
    for (const sub of stmt.descendantsOfType("template_substitution")) {
      if (subHasParamRoot(sub, params)) return true;
    }
    for (const bin of stmt.descendantsOfType("binary_expression")) {
      for (const side of ["left", "right"]) {
        const node = field(bin, side);
        if (node && !isLiteralish(node) && referencesParam(node, params)) return true;
      }
    }
    return false;
  },
  lexical: /\.(?:query|execute|raw)\s*\(\s*`[^`]*\$\{\s*req\./,
};

function subHasParamRoot(sub: TNode | null | undefined, params: Set<string>): boolean {
  const expr = named(sub)[0];
  return !!expr && referencesParam(expr, params);
}

function referencesParam(node: TNode | null | undefined, params: Set<string>): boolean {
  if (!node) return false;
  if (node.type === "identifier") return params.has(node.text);
  if (node.type === "member_expression") {
    const obj = field(node, "object");
    if (obj?.type === "identifier" && params.has(obj.text)) return true;
  }
  return named(node).some((c) => referencesParam(c, params));
}

const DYNAMIC_CODE_METHODS = new Set(["eval", "runInNewContext", "runInContext", "runInThisContext", "compileFunction"]);

export const EVL001: Rule = {
  id: "EVL-001",
  title: "Dynamic code execution with runtime input",
  severity: "critical",
  confidence: "high",
  cwe: "CWE-95",
  category: "Code injection",
  langs: ["js", "ts"],
  semantic: true,
  description:
    "eval(), new Function(), or vm.runIn* executes code assembled from a runtime value. If that value is user-controllable this is arbitrary code execution. " +
    "A compile-time literal argument (`Function(\"return 1\")`) is still poor style but not the injection this rule targets, so it stays silent. " +
    "Response-rooted payloads are escalated by DES-002.",
  remediation:
    "Replace dynamic evaluation with a data-driven lookup:\n\n```js\nconst actions = { deploy: runDeploy, rollback: runRollback };\nconst fn = actions[name];\nif (!fn) throw new Error(\"unknown action\");\nfn();\n```",
  referenceUrl: "https://cwe.mitre.org/data/definitions/95.html",
  query: `
(call_expression
  function: [(identifier) @fn (member_expression property: (property_identifier) @fn)]
  arguments: (arguments) @args)
(new_expression
  constructor: (identifier) @ctor
  arguments: (arguments) @nargs)
`,
  anchor: "fn",
  widen: "args",
  predicate: (m) => {
    const ctor = m.get("ctor");
    if (ctor?.text === "Function") {
      const body = (m.all["nargs"] ?? []).flatMap((n) => named(n))[0];
      return !!body && hasDynamic(body) && !containsResponse(body);
    }
    const name = m.get("fn")?.text ?? "";
    if (!DYNAMIC_CODE_METHODS.has(name)) return false;
    const a = args(m);
    const arg0 = a[0];
    if (!arg0 || isLiteralish(arg0) || !hasDynamic(arg0)) return false;
    if (containsResponse(arg0)) return false; // DES-002 owns response-derived payloads.
    return isRuntimeValue(arg0) || containsRequest(arg0);
  },
  lexical: /\b(?:eval|runInNewContext|runInContext)\s*\(/,
};
