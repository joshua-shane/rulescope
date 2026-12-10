/**
 * AST helpers for rule predicates. Everything here operates on real
 * tree-sitter nodes — the point is that rules judge syntax *structure*,
 * not raw text.
 *
 * web-tree-sitter 0.25 types child accessors as `(Node | null)[]`; every
 * traversal below normalises nulls once so predicates stay readable.
 */
import type { Node as TNode } from "web-tree-sitter";

type MaybeNode = TNode | null | undefined;

const FUNCTION_NODES = new Set([
  "function_declaration",
  "function_expression",
  "function",
  "generator_function",
  "generator_function_declaration",
  "arrow_function",
  "method_definition",
  "async_arrow_function",
  "async_function_declaration",
  "async_function_expression",
]);

/** All child nodes, nulls removed (anonymous tokens included). */
export function kids(node: MaybeNode): TNode[] {
  return (node?.children ?? []).filter((c): c is TNode => c !== null);
}

/** Named child nodes, nulls removed. */
export function named(node: MaybeNode): TNode[] {
  return (node?.namedChildren ?? []).filter((c): c is TNode => c !== null);
}

/** Field lookup normalised to undefined. */
export function field(node: MaybeNode, name: string): TNode | undefined {
  return node ? (node.childForFieldName(name) ?? undefined) : undefined;
}

/** Dot-joined access path: `req.query.name`, `buf.readUInt32BE`, `cp.exec`. */
export function dotted(node: MaybeNode): string {
  if (!node) return "";
  switch (node.type) {
    case "identifier":
    case "property_identifier":
    case "shorthand_property_identifier":
      return node.text;
    case "member_expression": {
      const obj = dotted(field(node, "object"));
      const p = field(node, "property")?.text ?? "?";
      return obj ? `${obj}.${p}` : p;
    }
    case "subscript_expression": {
      const obj = dotted(field(node, "object"));
      const key = field(node, "index")?.text.replace(/^["'`]|["'`]$/g, "") ?? "?";
      return obj ? `${obj}.${key}` : key;
    }
    case "call_expression":
      return dotted(field(node, "function")) + "()";
    default:
      return node.text;
  }
}

/** True for compile-time constant expressions (no identifiers, no interpolation). */
export function isLiteralish(node: MaybeNode): boolean {
  if (!node) return false;
  switch (node.type) {
    case "string":
    case "number":
    case "true":
    case "false":
    case "null":
    case "undefined":
      return true;
    case "template_string":
      // A backtick string counts as literal only without ${…} substitution.
      return !hasDescendant(node, (n) => n.type === "template_substitution");
    case "binary_expression":
      return isLiteralish(field(node, "left")) && isLiteralish(field(node, "right"));
    case "parenthesized_expression":
      return kids(node).filter((c) => c.isNamed).length <= 1 && isLiteralish(named(node)[0]);
    default:
      return false;
  }
}

/** Any runtime-value expression anywhere at/under `node` (identifier access, member, call, …). */
export function hasDynamic(node: MaybeNode): boolean {
  if (!node) return false;
  if (isLiteralish(node)) return false;
  switch (node.type) {
    case "identifier":
    case "member_expression":
    case "subscript_expression":
    case "call_expression":
    case "new_expression":
    case "await_expression":
    case "template_substitution":
    case "yield_expression":
      return true;
    default:
      return kids(node).some((c) => hasDynamic(c));
  }
}

/** True when the expression is built by `+` concatenation or `${…}` interpolation with a dynamic part. */
export function isTaintedConcat(node: MaybeNode): boolean {
  if (!node) return false;
  if (node.type === "binary_expression" && field(node, "operator")?.text === "+") {
    if (hasDynamic(field(node, "left")) || hasDynamic(field(node, "right"))) return true;
  }
  if (node.type === "template_string" && hasDescendant(node, (n) => n.type === "template_substitution")) return true;
  return kids(node).some((c) => isTaintedConcat(c));
}

/** All identifier texts under `node`. */
export function identifiersIn(node: MaybeNode, into = new Set<string>()): Set<string> {
  if (!node) return into;
  if (node.type === "identifier" || node.type === "shorthand_property_identifier") into.add(node.text);
  for (const c of kids(node)) identifiersIn(c, into);
  return into;
}

/** Formal parameter names of one function node (includes destructured bindings). */
export function paramNames(fn: TNode): string[] {
  const params = field(fn, "parameters");
  if (!params) return [];
  return [...identifiersIn(params)];
}

/** Parameter names visible from any enclosing function (innermost first). */
export function enclosingParams(node: MaybeNode): Set<string> {
  const out = new Set<string>();
  let cur: TNode | null = node?.parent ?? null;
  while (cur) {
    if (FUNCTION_NODES.has(cur.type)) for (const p of paramNames(cur)) out.add(p);
    cur = cur.parent;
  }
  return out;
}

/** True when the node references one of the enclosing function's parameters. */
export function touchesParam(node: TNode): boolean {
  const names = enclosingParams(node);
  if (names.size === 0) return false;
  for (const id of identifiersIn(node)) if (names.has(id)) return true;
  return false;
}

/** True when the dotted path is rooted in a request-ish object. */
export function isRequestPath(node: MaybeNode): boolean {
  const d = dotted(node);
  return /^(req|request|event|ctx|context)(\.|\b)/.test(d) || /^(req|request)$/.test(d);
}

/** Any node at/under `root` matching `test`. */
export function hasDescendant(root: MaybeNode, test: (n: TNode) => boolean): boolean {
  if (!root) return false;
  if (test(root)) return true;
  return kids(root).some((c) => hasDescendant(c, test));
}

/** Positional argument nodes of a call_expression (named, comma-free). */
export function argNodes(call: MaybeNode): TNode[] {
  return named(field(call, "arguments"));
}

/** `(...)` callee name of a call_expression, dotted. */
export function calleeName(call: MaybeNode): string {
  return dotted(field(call, "function"));
}

/** Unquote a `string` node's raw text. */
export function stringBody(node: MaybeNode): string {
  if (!node || node.type !== "string") return "";
  const t = node.text;
  return t.startsWith('"') || t.startsWith("'") ? t.slice(1, -1) : t;
}

/** Find `key: value` pair nodes in an object literal by key text. */
export function pairValue(obj: MaybeNode, key: string): TNode | undefined {
  if (!obj || obj.type !== "object") return undefined;
  for (const pair of named(obj).filter((c) => c.type === "pair")) {
    const k = field(pair, "key");
    const kt = k ? k.text.replace(/^["'`]|["'`]$/g, "") : "";
    if (kt === key) return field(pair, "value");
  }
  return undefined;
}

/** Pattern text inside a `regex` node. */
export function regexPattern(node: MaybeNode): string {
  return field(node, "pattern")?.text ?? "";
}
