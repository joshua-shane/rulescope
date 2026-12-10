import type { Node as TNode } from "web-tree-sitter";
import type { Match, Rule } from "../types.js";
import { dotted, hasDynamic, isLiteralish, isTaintedConcat } from "../ast.js";
import { args, containsRequest, containsResponse, isRuntimeValue } from "./common.js";

const DESERIALIZE_METHODS = new Set(["unserialize", "deserialize", "nodeDeserialize", "unmarshal", "fromBinary"]);

const DES001_QUERY = `
(call_expression
  function: [(identifier) @fn (member_expression property: (property_identifier) @fn)]
  arguments: (arguments) @args)
(call_expression
  function: (identifier) @req
  arguments: (arguments (_) @path))
`;

function firstArg(m: Match): TNode | undefined {
  return args(m)[0];
}

export const DES001: Rule = {
  id: "DES-001",
  title: "Unsafe deserialization of runtime data",
  severity: "high",
  confidence: "medium",
  cwe: "CWE-502",
  category: "Unsafe deserialization",
  langs: ["js", "ts"],
  semantic: true,
  description:
    "node-serialize-style `unserialize`/`deserialize` helpers rebuild functions and objects from attacker-readable payloads (JS function bodies execute on " +
    "revive). Dynamic `require(variable)` is the same failure mode: the module path is data that becomes code. Literals stay silent.",
  remediation:
    "Deserialize plain data with `JSON.parse` and validate the shape; never revive functions:\n\n```js\nconst cfg = JSON.parse(raw);\nif (typeof cfg !== \"object\" || cfg === null) throw new Error(\"bad payload\");\n```",
  referenceUrl: "https://cwe.mitre.org/data/definitions/502.html",
  query: DES001_QUERY,
  anchor: "fn",
  widen: "args",
  predicate: (m) => {
    const req = m.get("req");
    if (req?.text === "require") {
      const path = m.get("path");
      return !!path && hasDynamic(path) && isRuntimeValue(path);
    }
    const name = m.get("fn")?.text ?? "";
    if (!DESERIALIZE_METHODS.has(name)) return false;
    const a = firstArg(m);
    if (!a || !hasDynamic(a) || isLiteralish(a)) return false;
    return !containsResponse(a); // response-rooted payloads are owned by DES-002
  },
  lexical: /\b(?:unserialize|deserialize|nodeDeserialize|unmarshal)\s*\(/,
};

export const DES002: Rule = {
  id: "DES-002",
  title: "Untrusted HTTP response deserialized as code",
  severity: "critical",
  confidence: "high",
  cwe: "CWE-502",
  category: "Unsafe deserialization",
  langs: ["js", "ts"],
  semantic: true,
  description:
    "Code-executing sinks (`eval`, `new Function`, `vm.runIn*`, `unserialize`) are fed a value rooted in an HTTP response (`res.body`, `resp.text()`, " +
    "`response…`). Any upstream compromise of that endpoint — or a redirect to one — turns the response into a remote code channel.",
  remediation:
    "Treat responses as data only: `JSON.parse` them, validate the shape, and never execute their contents:\n\n```js\nconst payload = JSON.parse(await res.text());\nif (payload.kind !== \"report\") throw new Error(\"unexpected payload\");\n```",
  referenceUrl: "https://cwe.mitre.org/data/definitions/502.html",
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
    const name = ctor?.text === "Function" ? "Function" : (m.get("fn")?.text ?? "");
    const sinks = new Set(["eval", "runInNewContext", "runInContext", "compileFunction", ...DESERIALIZE_METHODS, "Function"]);
    if (!sinks.has(name)) return false;
    const a = name === "Function" ? (m.get("nargs")?.namedChildren[0] ?? undefined) : firstArg(m);
    return !!a && containsResponse(a);
  },
  lexical: /\b(?:eval|runInNewContext|unserialize)\s*\(\s*(?:res|resp|response|r)\b/,
};

const FS_METHODS = new Set([
  "readFile",
  "readFileSync",
  "writeFile",
  "writeFileSync",
  "createReadStream",
  "createWriteStream",
  "appendFile",
  "appendFileSync",
  "unlink",
  "unlinkSync",
]);

const FS_QUERY = `
(call_expression
  function: (member_expression object: (_) @mod property: (property_identifier) @m)
  arguments: (arguments) @args)
`;

function fsTarget(m: Match): TNode | null {
  const name = m.get("m")?.text ?? "";
  if (!FS_METHODS.has(name)) return null;
  const mod = m.get("mod");
  if (mod) {
    const root = mod.type === "identifier" ? mod.text : dotted(mod).split(".")[0];
    if (!/^(fs|fsp|fsPromises|promises|gracefulFs|fstream|fh|handle)$/i.test(root) && mod.type !== "call_expression") return null;
  }
  const target = args(m)[0];
  if (!target || isLiteralish(target)) return null;
  return target;
}

export const PAT001: Rule = {
  id: "PAT-001",
  title: "File path built from runtime value",
  severity: "medium",
  confidence: "medium",
  cwe: "CWE-22",
  category: "Path traversal",
  langs: ["js", "ts"],
  semantic: true,
  description:
    "An fs read/write call takes a path assembled from runtime values (concatenation, interpolation, or a non-constant variable). If any fragment reaches " +
    "the path unchanged, `../` sequences escape the intended directory. Direct request-field paths escalate to PAT-002; literal and SCREAMING_CASE paths stay silent.",
  remediation:
    "Resolve, then prove the path stayed inside the root:\n\n```js\nimport path from \"node:path\";\nconst target = path.resolve(base, name);\nif (!target.startsWith(path.resolve(base) + path.sep)) throw new Error(\"escape\");\n```",
  referenceUrl: "https://cwe.mitre.org/data/definitions/22.html",
  query: FS_QUERY,
  anchor: "m",
  widen: "args",
  predicate: (m) => {
    const target = fsTarget(m);
    if (!target || !isRuntimeValue(target)) return false;
    return !containsRequest(target); // PAT-002 owns request-rooted paths
  },
  lexical: /\bfs\.(?:readFile|writeFile|createReadStream|appendFile|unlink)\w*\(\s*[^"')]/,
};

export const PAT002: Rule = {
  id: "PAT-002",
  title: "User-controlled request field used as file path",
  severity: "critical",
  confidence: "high",
  cwe: "CWE-22",
  category: "Path traversal",
  langs: ["js", "ts"],
  semantic: true,
  description:
    "The path argument contains a `req.params` / `req.query` / `req.body` access — attacker-controlled text reaches the filesystem with no traversal check " +
    "on the node path. `res.sendFile`/`res.download` with a request field is the same sink through Express.",
  remediation:
    "Map request values to an allowlist of known files instead of naming paths directly:\n\n```js\nconst FILES = { report: \"/srv/app/report.pdf\" };\nres.sendFile(FILES[req.query.f] ?? FILES.report);\n```",
  referenceUrl: "https://cwe.mitre.org/data/definitions/22.html",
  query: `
(call_expression
  function: (member_expression object: (_) @mod property: (property_identifier) @m)
  arguments: (arguments) @args)
`,
  anchor: "m",
  widen: "args",
  predicate: (m) => {
    const name = m.get("m")?.text ?? "";
    const mod = m.get("mod");
    const target = args(m)[0];
    if (!target) return false;
    const expressSink =
      (name === "sendFile" || name === "download") && mod && /^(res|response)$/i.test(mod.type === "identifier" ? mod.text : dotted(mod).split(".")[0]);
    if (!expressSink && !FS_METHODS.has(name)) return false;
    if (!expressSink && mod) {
      const root = mod.type === "identifier" ? mod.text : dotted(mod).split(".")[0];
      if (!/^(fs|fsp|fsPromises|promises|gracefulFs)$/i.test(root)) return false;
    }
    return containsRequest(target) || (isTaintedConcat(target) && containsRequest(target));
  },
  lexical: /\b(?:fs\.(?:readFile|writeFile|createReadStream)\w*|res\.(?:sendFile|download))\s*\(\s*req\./,
};

const BND_METHODS = /^(?:read(?:UInt|Int|Float|Double)\w*|write(?:UInt|Int|Float|Double)\w*|subarray|slice|fill|copy)$/;

export const BND001: Rule = {
  id: "BND-001",
  title: "Buffer/array index taken straight from request data",
  severity: "medium",
  confidence: "medium",
  cwe: "CWE-129",
  category: "Bounds & allocation",
  langs: ["js", "ts"],
  semantic: true,
  description:
    "A subscript index or a buffer positional method (readUInt32LE, subarray, slice, …) is fed a request field with no visible bounds comparison. " +
    "Unvalidated indices read out-of-range (undefined) or off the end of a buffer view, and change program behaviour on attacker input.",
  remediation:
    "Validate the numeric input against the container length before indexing:\n\n```js\nconst i = Number.parseInt(req.query.i, 10);\nif (Number.isInteger(i) && i >= 0 && i < chunks.length) use(chunks[i]);\n```",
  referenceUrl: "https://cwe.mitre.org/data/definitions/129.html",
  query: `
(subscript_expression
  object: (_) @obj
  index: (_) @idx)
(call_expression
  function: (member_expression property: (property_identifier) @m)
  arguments: (arguments) @args)
`,
  anchor: "idx",
  widen: "args",
  predicate: (m) => {
    const idx = m.get("idx");
    if (idx) return containsRequest(idx);
    const name = m.get("m")?.text ?? "";
    if (!BND_METHODS.test(name)) return false;
    return args(m).some((a) => containsRequest(a));
  },
  lexical: /\.(?:readU?(?:Int|F)|subarray|slice)\s*\(\s*req\./,
};

export const BND002: Rule = {
  id: "BND-002",
  title: "Allocation sized by unvalidated runtime value",
  severity: "low",
  confidence: "low",
  cwe: "CWE-789",
  category: "Bounds & allocation",
  langs: ["js", "ts"],
  semantic: true,
  description:
    "`Buffer.allocUnsafe`/`Buffer.alloc` receives a size that is a request field or a function parameter (numbers are treated as reviewed literals). " +
    "Attacker-controlled sizes enable memory exhaustion, and allocUnsafe additionally exposes previous heap contents when the caller forgets to fill the buffer.",
  remediation:
    "Clamp the size and use `Buffer.alloc` (zero-filled) unless the performance delta is proven to matter:\n\n```js\nconst n = Math.min(Math.max(0, Number.parseInt(req.query.n, 10) || 0), 4096);\nconst buf = Buffer.alloc(n);\n```",
  referenceUrl: "https://cwe.mitre.org/data/definitions/789.html",
  query: `
(call_expression
  function: (member_expression object: (identifier) @mod property: (property_identifier) @m)
  arguments: (arguments (_) @size))
`,
  anchor: "m",
  widen: "size",
  predicate: (m) => {
    if (m.get("mod")?.text !== "Buffer") return false;
    const name = m.get("m")?.text ?? "";
    if (name !== "allocUnsafe" && name !== "alloc") return false;
    const size = m.get("size");
    if (!size || isLiteralish(size) || size.type === "number") return false;
    return containsRequest(size) || isRuntimeValue(size);
  },
  lexical: /Buffer\.alloc(?:Unsafe)?\(\s*(?:req|params|query|body)\b/,
};
