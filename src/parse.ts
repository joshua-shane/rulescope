/**
 * tree-sitter WASM front-end.
 *
 * Runtime and grammars are both WebAssembly — `web-tree-sitter` plus the
 * prebuilt grammar blobs shipped in `@vscode/tree-sitter-wasm`. No node-gyp,
 * no prebuild binaries, no container: `npm install` is the whole setup, and
 * the identical path works on Windows, macOS and Linux CI.
 *
 * Grammar files are resolved relative to the installed package via
 * createRequire + node:path, so nothing depends on the caller's cwd or on
 * POSIX separators.
 */
import path from "node:path";
import { createRequire } from "node:module";
import type { Language, Node as TNode, Parser as TParser, Query as TQuery, Tree } from "web-tree-sitter";
import type { LangId, Match } from "./types.js";

const require = createRequire(import.meta.url);

/** Grammar blob per supported language id. */
const GRAMMAR_FILES: Record<LangId, string> = {
  js: "tree-sitter-javascript.wasm",
  ts: "tree-sitter-typescript.wasm",
};

export interface Bundle {
  language: Language;
  parser: TParser;
  /** Compiled queries cached per rule id. */
  queries: Map<string, TQuery>;
}

/**
 * The Query class captured from the SAME ESM instance that produced the
 * Language objects. Requiring web-tree-sitter through CJS would evaluate a
 * second copy of the runtime, and `new Query(cjsQuery, esmLanguage)` fails —
 * every rule then silently "fails to compile".
 */
let QueryClass: (typeof import("web-tree-sitter"))["Query"] | null = null;

export type ParseOutcome =
  | { ok: true; tree: Tree }
  | { ok: false; note: string };

let bundlePromise: Promise<Record<LangId, Bundle> | null> | null = null;

function wasmDir(): string {
  const pkg = require.resolve("@vscode/tree-sitter-wasm/package.json");
  return path.join(path.dirname(pkg), "wasm");
}

/**
 * Initialise the runtime and load every grammar once, then reuse for the whole
 * process (tests and scans alike). Returns null only when WASM genuinely
 * cannot run here — the engine then switches to documented lexical mode.
 */
export function getBundles(): Promise<Record<LangId, Bundle> | null> {
  bundlePromise ??= (async () => {
    try {
      const mod = await import("web-tree-sitter");
      const { Parser, Language } = mod;
      QueryClass = mod.Query;
      await Parser.init();
      const dir = wasmDir();
      const out = {} as Record<LangId, Bundle>;
      for (const lang of Object.keys(GRAMMAR_FILES) as LangId[]) {
        const language = await Language.load(path.join(dir, GRAMMAR_FILES[lang]));
        const parser = new Parser();
        parser.setLanguage(language);
        out[lang] = { language, parser, queries: new Map() };
      }
      return out;
    } catch {
      return null;
    }
  })();
  return bundlePromise;
}

/** True when real-AST parsing is usable in this process. */
export async function astAvailable(): Promise<boolean> {
  return (await getBundles()) !== null;
}

export function parseSource(bundle: Bundle, code: string): ParseOutcome {
  try {
    const tree = bundle.parser.parse(code);
    if (!tree) return { ok: false, note: "parser returned no tree" };
    return { ok: true, tree };
  } catch (e) {
    return { ok: false, note: String((e as Error).message) };
  }
}

/** Compile (and cache) a rule query for one language bundle. */
export function compileQuery(bundle: Bundle, cacheKey: string, source: string): TQuery | null {
  const hit = bundle.queries.get(cacheKey);
  if (hit) return hit;
  if (!QueryClass) return null;
  try {
    const q = new QueryClass(bundle.language, source);
    bundle.queries.set(cacheKey, q);
    return q;
  } catch {
    return null;
  }
}

/** Group tree-sitter's flat capture list into a Match. */
export function toMatch(captures: { name: string; node: TNode }[]): Match {
  const all: Record<string, TNode[]> = {};
  for (const c of captures) (all[c.name] ??= []).push(c.node);
  return {
    all,
    get(name: string) {
      return all[name]?.[0];
    },
  };
}
