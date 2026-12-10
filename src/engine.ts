import fs from "node:fs";
import path from "node:path";
import type { Node as TNode } from "web-tree-sitter";
import type { Finding, LangId, Rule, ScanOptions, ScanResult, ScannedFile } from "./types.js";
import { SEVERITY_ORDER } from "./types.js";
import { ALL_RULES, rulesForLang } from "./registry.js";
import { compileQuery, getBundles, parseSource, toMatch } from "./parse.js";
import { discoverFiles, fileTarget, type DiscoveredFile } from "./walk.js";
import { applyBaseline, collectSuppressions, isSuppressed, loadBaseline, mergeSuppressions } from "./suppress.js";
import { snippetAt } from "./util.js";

type ScanFile = ScannedFile;

function allowed(rule: Rule, opts: ScanOptions): boolean {
  if (opts.onlyRules?.length && !opts.onlyRules.includes(rule.id)) return false;
  if (opts.excludeRules?.includes(rule.id)) return false;
  return true;
}

/** Pick the node that anchors the finding: declared anchor, then widen, then anything. */
function anchorNode(caps: Record<string, TNode[]>, rule: Rule): TNode | null {
  const named = caps[rule.anchor]?.[0] ?? (rule.widen ? caps[rule.widen]?.[0] : undefined);
  if (named) return named;
  for (const list of Object.values(caps)) if (list[0]) return list[0];
  return null;
}

export async function scan(target: string, opts: ScanOptions): Promise<ScanResult> {
  const absTarget = path.resolve(target);
  const stat = fs.existsSync(absTarget) ? fs.statSync(absTarget) : null;
  const rootAbs = stat?.isDirectory() ? absTarget : path.dirname(absTarget);
  const langs: LangId[] = opts.langs?.length ? opts.langs : ["js", "ts"];

  const discovered: DiscoveredFile[] = stat?.isFile()
    ? fileTarget(rootAbs, absTarget, langs)
      ? [fileTarget(rootAbs, absTarget, langs)!]
      : []
    : discoverFiles(rootAbs, opts.ignoreGlobs ?? [], langs);

  const findings: Finding[] = [];
  const skipped: ScanResult["skipped"] = [];
  const parserErrors: ScanResult["parserErrors"] = [];
  const parsedFiles: ScanFile[] = [];
  let astFiles = 0;
  let lexicalFiles = 0;

  const bundles = await getBundles();

  for (const d of discovered) {
    let content: string;
    try {
      content = fs.readFileSync(d.absPath, "utf8");
    } catch (e) {
      skipped.push({ file: d.relPath, note: `unreadable: ${String((e as Error).message)}` });
      continue;
    }
    const file: ScanFile = {
      absPath: d.absPath,
      relPath: d.relPath,
      lang: d.lang,
      content,
      lines: content.split(/\r?\n/),
    };
    parsedFiles.push(file);
    const mode = analyzeFile(file, rulesForLang(d.lang).filter((r) => allowed(r, opts)), bundles, findings, skipped, parserErrors);
    if (mode === "ast") astFiles++;
    else lexicalFiles++;
  }

  const sup = mergeSuppressions(parsedFiles.map((p) => collectSuppressions(p.relPath, p.lines)));
  const kept = findings.filter((f) => !isSuppressed(sup, f));
  const { kept: finalFindings } = applyBaseline(kept, loadBaseline(opts.baselineFile ?? ""));
  const unique = dedupeSorted(finalFindings);

  const parserMode: ScanResult["parserMode"] = lexicalFiles === 0 ? "ast" : astFiles === 0 ? "lexical" : "mixed";
  return { root: rootAbs, findings: unique, skipped, filesScanned: parsedFiles.length, parserMode, parserErrors };
}

/**
 * Parse and evaluate one file. Returns the mode used ("ast" or "lexical").
 * Shared by the directory scan and the in-memory test/embedding API.
 */
function analyzeFile(
  file: ScanFile,
  rules: Rule[],
  bundles: Awaited<ReturnType<typeof getBundles>>,
  findings: Finding[],
  notes: ScanResult["skipped"],
  parserErrors: ScanResult["parserErrors"]
): "ast" | "lexical" {
  if (!bundles) {
    // Documented degraded mode: line-scoped lexical patterns, low confidence.
    for (const rule of rules) runLexical(rule, file, findings);
    return "lexical";
  }
  const outcome = parseSource(bundles[file.lang], file.content);
  if (!outcome.ok) {
    parserErrors.push({ file: file.relPath, note: outcome.note });
    for (const rule of rules) runLexical(rule, file, findings);
    return "lexical";
  }
  for (const rule of rules) {
    const q = compileQuery(bundles[file.lang], rule.id, rule.query);
    if (!q) {
      notes.push({ file: file.relPath, note: `rule ${rule.id}: query failed to compile` });
      continue;
    }
    try {
      for (const mm of q.matches(outcome.tree.rootNode)) {
        const match = toMatch(mm.captures);
        if (rule.predicate && !rule.predicate(match)) continue;
        const anchor = anchorNode(match.all, rule);
        if (!anchor) continue;
        const widened = rule.widen ? match.all[rule.widen]?.[0] : undefined;
        const endLine = Math.max(anchor.endPosition.row, widened?.endPosition.row ?? 0) + 1;
        pushFinding(findings, rule, file, anchor.startPosition.row + 1, anchor.startPosition.column + 1, endLine, file.lines, false);
      }
    } catch (e) {
      notes.push({ file: file.relPath, note: `rule ${rule.id} errored: ${String((e as Error).message)}` });
    }
  }
  return "ast";
}

/** In-memory scan: code in, findings out (suppressions included). Used by tests and embedders. */
export async function scanSource(code: string, lang: LangId = "js", opts: ScanOptions = { failOn: "info", langs: [lang] }): Promise<Finding[]> {
  const bundles = await getBundles();
  const file: ScanFile = { absPath: `<memory:${lang}>`, relPath: `snippet.${lang}`, lang, content: code, lines: code.split(/\r?\n/) };
  const findings: Finding[] = [];
  const notes: ScanResult["skipped"] = [];
  const errors: ScanResult["parserErrors"] = [];
  analyzeFile(file, rulesForLang(lang).filter((r) => allowed(r, opts)), bundles, findings, notes, errors);
  const sup = mergeSuppressions([collectSuppressions(file.relPath, file.lines)]);
  return dedupeSorted(findings.filter((f) => !isSuppressed(sup, f)));
}

function dedupeSorted(findings: Finding[]): Finding[] {
  findings.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.column - b.column || a.ruleId.localeCompare(b.ruleId));
  const seen = new Set<string>();
  return findings.filter((f) => {
    const k = `${f.ruleId}@${f.file}:${f.line}:${f.column}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

/** Line-scoped fallback used only when the WASM parser is unavailable. */
function runLexical(rule: Rule, file: ScannedFile, sink: Finding[]): void {
  for (let i = 0; i < file.lines.length; i++) {
    const line = file.lines[i];
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("//") || trimmed.startsWith("/*") || trimmed.startsWith("*")) continue;
    const codePart = stripTrailingComment(line);
    if (!codePart.trim()) continue;
    const hit = rule.lexical.exec(codePart);
    if (!hit) continue;
    const column = codePart.indexOf(hit[0]) + 1;
    pushFinding(sink, rule, file, i + 1, column, i + 1, file.lines, true);
  }
}

function stripTrailingComment(line: string): string {
  let inStr: string | null = null;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inStr) {
      if (ch === "\\") i++;
      else if (ch === inStr) inStr = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === "`") {
      inStr = ch;
      continue;
    }
    if (ch === "/" && line[i + 1] === "/") return line.slice(0, i);
  }
  return line;
}

function pushFinding(
  sink: Finding[],
  rule: Rule,
  file: ScannedFile,
  line: number,
  column: number,
  endLine: number,
  lines: string[],
  degraded: boolean
): void {
  const snippet = snippetAt(lines, line);
  const id = `${rule.id}@${file.relPath}:${line}:${column}`;
  sink.push({
    id,
    ruleId: rule.id,
    title: rule.title,
    severity: rule.severity,
    file: file.relPath,
    line,
    column,
    endLine: endLine > line ? endLine : undefined,
    snippet,
    description: rule.description,
    remediation: rule.remediation,
    referenceUrl: rule.referenceUrl,
    confidence: degraded ? "low" : rule.confidence,
    cwe: rule.cwe,
  });
}

/** Findings at/above the fail threshold (drives exit code 1). */
export function failing(findings: Finding[], failOn: keyof typeof SEVERITY_ORDER): Finding[] {
  return findings.filter((f) => SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[failOn]);
}

/** Rule ids known to the registry (for docs + coverage gates). */
export function registryIds(): string[] {
  return ALL_RULES.map((r) => r.id);
}
