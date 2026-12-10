import fs from "node:fs";
import path from "node:path";
import type { LangId } from "./types.js";
import { globMatch } from "./util.js";

const SKIP_DIRS = new Set(["node_modules", ".git", ".hg", ".svn", "dist", "build", "coverage", ".cache", ".next", ".turbo"]);

export const EXT_LANG: Record<string, LangId> = {
  ".js": "js",
  ".mjs": "js",
  ".cjs": "js",
  ".ts": "ts",
  ".mts": "ts",
  ".cts": "ts",
};

export interface DiscoveredFile {
  absPath: string;
  relPath: string;
  lang: LangId;
}

function langOf(name: string): LangId | null {
  return EXT_LANG[path.extname(name).toLowerCase()] ?? null;
}

/** Walk a directory collecting scannable source files (sorted, deterministic). */
export function discoverFiles(rootAbs: string, ignoreGlobs: string[], langs: LangId[]): DiscoveredFile[] {
  const out: DiscoveredFile[] = [];
  const want = new Set(langs);
  const visit = (dir: string, rel: string): void => {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries.sort((a, b) => a.name.localeCompare(b.name))) {
      const abs = path.join(dir, e.name);
      const relPosix = rel ? `${rel}/${e.name}` : e.name;
      if (e.isDirectory()) {
        if (SKIP_DIRS.has(e.name)) continue;
        visit(abs, relPosix);
        continue;
      }
      if (!e.isFile()) continue;
      const lang = langOf(e.name);
      if (!lang || !want.has(lang)) continue;
      if (ignoreGlobs.some((g) => globMatch(g, relPosix))) continue;
      out.push({ absPath: abs, relPath: relPosix, lang });
    }
  };
  visit(rootAbs, "");
  return out;
}

/** A directly-named file target (single-file scan). */
export function fileTarget(rootAbs: string, abs: string, langs: LangId[]): DiscoveredFile | null {
  const lang = langOf(path.basename(abs));
  if (!lang || !langs.includes(lang)) return null;
  return { absPath: abs, relPath: relPosix(rootAbs, abs), lang };
}

function relPosix(root: string, abs: string): string {
  return path.relative(root, abs).split(path.sep).join("/") || path.basename(abs);
}
