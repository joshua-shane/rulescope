#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { Finding, LangId, ScanOptions, ScanResult, Severity } from "./types.js";
import { SEVERITY_ORDER } from "./types.js";
import { failing, scan } from "./engine.js";
import { formatJson, formatSarif, formatTable } from "./formatters.js";
import { defaultConfigPath, loadConfig, normalizeLang, ROADMAP_LANGS, type Config } from "./config.js";
import { allRuleMeta } from "./registry.js";
import { VERSION } from "./util.js";

const USAGE = `rulescope ${VERSION} — a lightweight SAST rule engine on real syntax trees (tree-sitter WASM)

USAGE
  rulescope [scan] [PATH]       Scan a directory or file (default: .)
  rulescope rules [--json]      List all rules (id, severity, CWE, title)

FLAGS
  --help, -h            Show this help
  --version, -v         Print version
  --json                Shorthand for --format json
  --format FMT          table (default) | json | sarif
  --fail-on SEV         Exit 1 when findings exist at/above critical|high|medium|low|info (default medium)
  --lang L              Restrict scanning to one language: js | ts
                        (python|go|java are on the roadmap — see README)
  --config FILE         JSON config file (see README config table)
  --ignore GLOB         Path glob to skip (repeatable)
  --only-rule ID        Run only this rule (repeatable)
  --exclude-rule ID     Disable this rule (repeatable)
  --baseline FILE       Suppress findings matching a previously written baseline
  --write-baseline FILE Write current findings to a baseline file
  --quiet               Suppress skip notes in table output
  --no-color            Disable ANSI colors

Suppression (inline)
  // rulescope:ignore SQL-001 audited literal      own-line  → NEXT line
  db.query(sql); // rulescope:ignore SQL-001 ok    trailing  → its OWN line

Exit codes: 0 clean · 1 findings at/above --fail-on · 2 usage/internal error
`;

const SEVERITIES = ["critical", "high", "medium", "low", "info"];

interface CliArgs {
  command: "scan" | "rules" | "help";
  targets: string[];
  format: "table" | "json" | "sarif";
  failOn?: Severity;
  config?: string;
  ignore: string[];
  only: string[];
  exclude: string[];
  baseline?: string;
  writeBaseline?: string;
  lang?: string;
  quiet: boolean;
  color: boolean;
  version: boolean;
}

class UsageError extends Error {}

function parseArgs(argv: string[]): CliArgs {
  const args: CliArgs = {
    command: "scan",
    targets: [],
    format: "table",
    ignore: [],
    only: [],
    exclude: [],
    quiet: false,
    color: process.stdout.isTTY === true && process.env.NO_COLOR === undefined,
    version: false,
  };
  let i = 0;
  const positional: string[] = [];
  while (i < argv.length) {
    const a = argv[i];
    const next = (): string => {
      i++;
      const v = argv[i];
      if (v === undefined) throw new UsageError(`missing value for ${a}`);
      return v;
    };
    switch (a) {
      case "--help":
      case "-h":
        args.command = "help";
        break;
      case "--version":
      case "-v":
        args.version = true;
        break;
      case "--json":
        args.format = "json";
        break;
      case "--format": {
        const f = next();
        if (f !== "table" && f !== "json" && f !== "sarif") throw new UsageError(`unknown --format ${f} (table|json|sarif)`);
        args.format = f;
        break;
      }
      case "--fail-on": {
        const s = next() as Severity;
        if (!SEVERITIES.includes(s)) throw new UsageError(`unknown --fail-on ${s} (want ${SEVERITIES.join("|")})`);
        args.failOn = s;
        break;
      }
      case "--lang":
        args.lang = next();
        break;
      case "--config":
        args.config = next();
        break;
      case "--ignore":
        args.ignore.push(next());
        break;
      case "--only-rule":
        args.only.push(next());
        break;
      case "--exclude-rule":
        args.exclude.push(next());
        break;
      case "--baseline":
        args.baseline = next();
        break;
      case "--write-baseline":
        args.writeBaseline = next();
        break;
      case "--quiet":
        args.quiet = true;
        break;
      case "--no-color":
        args.color = false;
        break;
      case "scan":
      case "rules":
        positional.unshift(a);
        break;
      default:
        if (a.startsWith("--")) throw new UsageError(`unknown flag ${a}`);
        positional.push(a);
    }
    i++;
  }
  if (positional[0] === "rules") args.command = "rules";
  else if (positional[0] === "scan") {
    args.command = "scan";
    args.targets = positional.slice(1);
  } else if (positional.length > 0) {
    args.targets = positional;
  }
  return args;
}

function mergeConfig(args: CliArgs, root: string): ScanOptions {
  let cfg: Config = {};
  const cfgPath = args.config ?? defaultConfigPath(root);
  if (cfgPath) cfg = loadConfig(cfgPath);
  if (args.lang) {
    const id = normalizeLang(args.lang);
    if (!id) {
      if (ROADMAP_LANGS.includes(args.lang.toLowerCase())) {
        throw new UsageError(`--lang ${args.lang} is not supported in ${VERSION} (roadmap: ${ROADMAP_LANGS.join(", ")}). Supported: js, ts.`);
      }
      throw new UsageError(`unknown --lang ${args.lang} (supported: js, ts)`);
    }
    cfg.langs = [id];
  }
  const failOn = (args.failOn ?? cfg.failOn ?? "medium") as Severity;
  const onlyRules = args.only.length ? args.only : cfg.onlyRules;
  const excludeRules = args.exclude.length ? args.exclude : cfg.excludeRules;
  const ignoreGlobs = args.ignore.length ? args.ignore : cfg.ignore;
  const baselineFile = args.baseline ?? cfg.baseline;
  if (cfg.format && args.format === "table" && !process.argv.includes("--json")) args.format = cfg.format;
  if (cfg.quiet && !args.quiet) args.quiet = true;
  if (cfg.color === false && args.color) args.color = false;
  return { failOn, langs: cfg.langs, onlyRules, excludeRules, ignoreGlobs, baselineFile, quiet: args.quiet };
}

/** Default language set for a scan (all supported). */
const ALL_LANGS: LangId[] = ["js", "ts"];

export async function main(argv: string[]): Promise<number> {
  let args: CliArgs;
  try {
    args = parseArgs(argv);
  } catch (e) {
    process.stderr.write(`${USAGE}\nError: ${(e as Error).message}\n`);
    return 2;
  }
  if (args.command === "help" && argv.length > 0) {
    process.stdout.write(USAGE);
    return 0;
  }
  if (args.version) {
    process.stdout.write(`rulescope ${VERSION}\n`);
    return 0;
  }

  if (args.command === "rules") {
    const rules = allRuleMeta();
    if (args.format === "json") {
      process.stdout.write(JSON.stringify(rules, null, 2) + "\n");
      return 0;
    }
    for (const r of rules) {
      process.stdout.write(`${r.id}  ${r.severity.padEnd(8)} ${r.cwe.padEnd(8)} ${r.semantic ? "ast " : "lex "} ${r.title}\n`);
    }
    process.stdout.write(`\n${rules.length} rules\n`);
    return 0;
  }

  const target = args.targets[0] ?? ".";
  const absTarget = path.resolve(target);
  if (!fs.existsSync(absTarget)) {
    process.stderr.write(`path not found: ${target}\n`);
    return 2;
  }
  let opts: ScanOptions;
  try {
    opts = mergeConfig(args, fs.statSync(absTarget).isDirectory() ? absTarget : path.dirname(absTarget));
  } catch (e) {
    process.stderr.write(`Error: ${(e as Error).message}\n`);
    return 2;
  }
  if (!opts.langs) opts.langs = ALL_LANGS;

  let result: ScanResult;
  try {
    result = await scan(absTarget, opts);
  } catch (e) {
    process.stderr.write(`scan error: ${String((e as Error).stack ?? e)}\n`);
    return 2;
  }
  if (args.writeBaseline) {
    try {
      const { writeBaseline } = await import("./suppress.js");
      writeBaseline(path.resolve(args.writeBaseline), result.findings);
    } catch (e) {
      process.stderr.write(`failed to write baseline: ${(e as Error).message}\n`);
      return 2;
    }
  }
  const out =
    args.format === "json" ? formatJson(result) : args.format === "sarif" ? formatSarif(result, path.resolve(target)) : formatTable(result, args.color, opts.quiet === true);
  process.stdout.write(out + "\n");
  const failed: Finding[] = failing(result.findings, opts.failOn);
  return failed.length > 0 ? 1 : 0;
}

function isMainModule(): boolean {
  const entry = process.argv[1];
  return entry !== undefined && path.resolve(entry) === fileURLToPath(import.meta.url);
}

if (isMainModule()) {
  main(process.argv.slice(2))
    .then((code) => {
      // exitCode (not process.exit) so large redirected stdout is fully flushed.
      process.exitCode = code;
    })
    .catch((e) => {
      process.stderr.write(`internal error: ${String((e as Error).stack ?? e)}\n`);
      process.exitCode = 2;
    });
}
