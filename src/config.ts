import fs from "node:fs";
import path from "node:path";
import type { LangId, Severity } from "./types.js";

export interface Config {
  failOn?: Severity;
  langs?: LangId[];
  ignore?: string[];
  onlyRules?: string[];
  excludeRules?: string[];
  baseline?: string;
  quiet?: boolean;
  format?: "table" | "json" | "sarif";
  color?: boolean;
}

const LANG_ALIAS: Record<string, LangId> = { js: "js", javascript: "js", ts: "ts", typescript: "ts" };

export function normalizeLang(value: string): LangId | null {
  return LANG_ALIAS[value.toLowerCase()] ?? null;
}

/** Unresolved --lang values that we intentionally do not ship in 0.1.0. */
export const ROADMAP_LANGS = ["python", "go", "java"];

/** Load a JSON config file; unknown keys are ignored, bad values rejected. */
export function loadConfig(file: string): Config {
  const abs = path.resolve(file);
  if (!fs.existsSync(abs)) throw new Error(`config file not found: ${file}`);
  let raw: Record<string, unknown>;
  try {
    raw = JSON.parse(fs.readFileSync(abs, "utf8")) as Record<string, unknown>;
  } catch (e) {
    throw new Error(`config file is not valid JSON: ${String((e as Error).message)}`);
  }
  const cfg: Config = {};
  const sevs = ["critical", "high", "medium", "low", "info"];
  if (typeof raw.failOn === "string") {
    if (!sevs.includes(raw.failOn)) throw new Error(`config failOn must be one of ${sevs.join(", ")}`);
    cfg.failOn = raw.failOn as Severity;
  }
  if (Array.isArray(raw.langs)) {
    cfg.langs = raw.langs.map((l) => {
      const id = normalizeLang(String(l));
      if (!id) throw new Error(`config langs: unsupported language ${l}`);
      return id;
    });
  }
  for (const key of ["ignore", "onlyRules", "excludeRules"] as const) {
    if (Array.isArray(raw[key])) cfg[key] = raw[key].map(String);
  }
  if (typeof raw.baseline === "string") cfg.baseline = raw.baseline;
  if (typeof raw.quiet === "boolean") cfg.quiet = raw.quiet;
  if (typeof raw.format === "string") {
    if (!["table", "json", "sarif"].includes(raw.format)) throw new Error(`config format must be table|json|sarif`);
    cfg.format = raw.format as Config["format"];
  }
  if (typeof raw.color === "boolean") cfg.color = raw.color;
  return cfg;
}

/** Default config location (like .secretguard / iac-guard conventions). */
export function defaultConfigPath(root: string): string | undefined {
  const p = path.join(root, ".rulescope.json");
  return fs.existsSync(p) ? p : undefined;
}
