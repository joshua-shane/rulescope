import type { Node as TNode } from "web-tree-sitter";
import { dotted, field, hasDescendant, hasDynamic, identifiersIn, named, stringBody } from "../ast.js";
import type { Match } from "../types.js";

/** Method name (last path segment) of the captured callee. */
export function callName(m: Match): string {
  const n = m.get("fn");
  if (!n) return "";
  return dotted(n).replace(/\(\)$/, "").split(".").pop() ?? "";
}

/** Root object of the callee path ("cp" for cp.exec, "" for bare exec()). */
export function callRoot(m: Match): string {
  const n = m.get("fn");
  if (!n || n.type === "identifier") return "";
  let cur: TNode = n;
  while (cur.type === "member_expression") cur = field(cur, "object") ?? cur;
  if (cur.type === "subscript_expression") cur = field(cur, "object") ?? cur;
  return cur.text;
}

/** Positional args of the captured `arguments` node. */
export function args(m: Match): TNode[] {
  return named(m.get("args"));
}

/** Any dotted path under `node` rooted in a request-like object. */
export function containsRequest(node: TNode | null | undefined): boolean {
  if (!node) return false;
  if (node.type === "member_expression" && /^(req|request|event)(\.|\b)/.test(dotted(node))) return true;
  return node.children.some((c) => containsRequest(c));
}

/** Any dotted path under `node` rooted in res/resp/response or reading `.body`. */
export function containsResponse(node: TNode | null | undefined): boolean {
  if (!node) return false;
  if (node.type === "member_expression") {
    const d = dotted(node);
    if (/^(res|resp|response)\b/.test(d) || d.includes(".body") || /\.(text|json)\(\)$/.test(d)) return true;
  }
  if (node.type === "await_expression" && hasDescendant(node, (n) => n.type === "call_expression" && /\.(text|json)\(\)$/.test(dotted(n)))) return true;
  return node.children.some((c) => containsResponse(c));
}

/** Uppercase module constants (SCREAMING_SNAKE) are treated as compile-time config. */
export function isConstantIdentifier(node: TNode | null | undefined): boolean {
  return !!node && node.type === "identifier" && /^[A-Z][A-Z0-9_]{1,}$/.test(node.text);
}

/** process.env.X member chain — config, not attacker data. */
export function isEnvValue(node: TNode | null | undefined): boolean {
  return !!node && (dotted(node).startsWith("process.env") || hasDescendant(node, (n) => n.type === "member_expression" && dotted(n).startsWith("process.env")));
}

/** Node builtins whose mere mention is not a runtime value. */
const STATIC_GLOBALS = new Set([
  "path", "fs", "os", "crypto", "http", "https", "net", "tls", "zlib", "stream", "events", "util", "url", "dns",
  "Buffer", "JSON", "Math", "Date", "String", "Number", "Array", "Object", "Boolean", "Symbol", "Promise", "Map", "Set",
  "process", "require", "module", "exports", "__dirname", "__filename", "global", "globalThis", "console", "URL", "TextEncoder",
]);

/**
 * True when every identifier in the subtree is a compile-time constant:
 * SCREAMING_CASE, a node builtin/global, or a property name. Used to keep
 * `path.join(NOTES_DIR, "x")`-style config code silent while runtime data fires.
 */
export function isCompileTimeExpr(node: TNode | null | undefined): boolean {
  if (!node) return true;
  for (const id of identifiersIn(node)) {
    if (/^[A-Z][A-Z0-9_]{1,}$/.test(id)) continue;
    if (STATIC_GLOBALS.has(id)) continue;
    return false;
  }
  return true;
}

/** Dynamic (per hasDynamic), not a SCREAMING constant, not env config. */
export function isRuntimeValue(node: TNode | null | undefined): boolean {
  if (!node) return false;
  if (!hasDynamic(node)) return false;
  if (isConstantIdentifier(node)) return false;
  if (isEnvValue(node)) return false;
  if (isCompileTimeExpr(node)) return false;
  return true;
}

export { stringBody };
