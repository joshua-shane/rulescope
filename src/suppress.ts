import fs from "node:fs";
import path from "node:path";
import type { Finding } from "./types.js";
import { shaLikeFingerprint } from "./util.js";

/**
 * Suppression directives — the two placements mean different things and must
 * not be conflated (a sibling repo merged them and silently hid findings):
 *
 *  - OWN-LINE  — the whole trimmed line is a comment with the directive:
 *      // rulescope:ignore SQL-001 audited literal
 *    applies to the NEXT line.
 *  - TRAILING  — the directive follows code on the same line:
 *      db.query(sql); // rulescope:ignore SQL-001 audited
 *    applies to its OWN line only.
 */
const DIRECTIVE = /rulescope:ignore\s+([A-Z][A-Z0-9]{1,6}-\d{3})(?:\s+(\S[^\n]*))?/;

export interface SuppressionMap {
  /** file → set of `${ruleId}:${line}` suppressed. */
  byFile: Map<string, Set<string>>;
}

function ownLineDirective(trimmed: string): boolean {
  return trimmed.startsWith("//") || (trimmed.startsWith("/*") && trimmed.includes("*/") && trimmed.replace(/\/\*|\*\//g, "").trim().startsWith("rulescope:ignore"));
}

export function collectSuppressions(file: string, lines: string[]): SuppressionMap {
  const set = new Set<string>();
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (!trimmed.includes("rulescope:ignore")) continue;
    const m = DIRECTIVE.exec(trimmed);
    if (!m) continue;
    const ruleId = m[1];
    if (ownLineDirective(trimmed)) {
      // Own-line directives suppress the NEXT line (1-based i+2).
      set.add(`${ruleId}:${i + 2}`);
    } else {
      // Trailing directives suppress their OWN line.
      set.add(`${ruleId}:${i + 1}`);
    }
  }
  return { byFile: new Map([[file, set]]) };
}

export function mergeSuppressions(maps: SuppressionMap[]): Map<string, Set<string>> {
  const out = new Map<string, Set<string>>();
  for (const m of maps) {
    for (const [file, set] of m.byFile) {
      if (!out.has(file)) out.set(file, new Set());
      for (const key of set) out.get(file)!.add(key);
    }
  }
  return out;
}

export function isSuppressed(sup: Map<string, Set<string>>, f: Finding): boolean {
  const set = sup.get(f.file);
  if (!set) return false;
  if (set.has(`${f.ruleId}:${f.line}`)) return true;
  // A finding spanning several lines (widen) is suppressed when the directive
  // targets ANY line it covers — but own-line directives were already mapped
  // to their target line above, so only exact covered lines count here.
  if (f.endLine && f.endLine > f.line) {
    for (let l = f.line; l <= f.endLine; l++) if (set.has(`${f.ruleId}:${l}`)) return true;
  }
  return false;
}

// ---------- baseline ----------

export interface BaselineEntry {
  ruleId: string;
  file: string;
  fingerprint: string;
}

export interface Baseline {
  version: 1;
  entries: BaselineEntry[];
}

export function fingerprintOf(f: Finding): string {
  // Deliberately line-independent: a baseline entry should survive unrelated
  // edits that shift the finding by a few lines.
  return shaLikeFingerprint([f.ruleId, f.file, f.snippet.replace(/\s+/g, " ").toLowerCase()]);
}

export function loadBaseline(file: string): Baseline | null {
  if (!file) return null;
  const abs = path.resolve(file);
  if (!fs.existsSync(abs)) return null;
  try {
    const data = JSON.parse(fs.readFileSync(abs, "utf8")) as Baseline;
    if (data.version === 1 && Array.isArray(data.entries)) return data;
  } catch {
    /* malformed baseline → treated as absent */
  }
  return null;
}

export function applyBaseline(findings: Finding[], baseline: Baseline | null): { kept: Finding[]; baselined: number } {
  if (!baseline) return { kept: findings, baselined: 0 };
  const set = new Set(baseline.entries.map((e) => e.fingerprint));
  const kept = findings.filter((f) => !set.has(fingerprintOf(f)));
  return { kept, baselined: findings.length - kept.length };
}

export function writeBaseline(file: string, findings: Finding[]): void {
  const entries = findings.map((f) => ({ ruleId: f.ruleId, file: f.file, fingerprint: fingerprintOf(f) }));
  fs.writeFileSync(file, JSON.stringify({ version: 1, entries }, null, 2) + "\n", "utf8");
}
