/** Shared finding schema and rule contracts for rulescope. */

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

export type Confidence = "high" | "medium" | "low";

/** Languages rulescope parses with real syntax trees in 0.1.x. */
export type LangId = "js" | "ts";

/** A single detected issue. `file` is always repo-relative (forward slashes). */
export interface Finding {
  /** Stable composite id: `${ruleId}@${file}:${line}`. */
  id: string;
  ruleId: string;
  title: string;
  severity: Severity;
  file: string;
  line: number;
  /** 1-based column of the offending node. */
  column: number;
  /** 1-based last line of the offending node. */
  endLine?: number;
  snippet: string;
  description: string;
  remediation: string;
  referenceUrl: string;
  confidence: Confidence;
  /** Real CWE identifier, e.g. "CWE-89". */
  cwe: string;
}

/**
 * One match produced by running a rule's tree-sitter query against a file.
 * Captures are grouped by name; predicates inspect them to decide.
 */
export interface Match {
  /** All captured nodes grouped by capture name, in source order. */
  all: Record<string, import("web-tree-sitter").Node[]>;
  /** First node captured under `name`, if any. */
  get(name: string): import("web-tree-sitter").Node | undefined;
}

/**
 * Declarative rule. `query` is a tree-sitter S-expression run on the real
 * syntax tree; `predicate` (optional) carries the semantic judgement that a
 * pure pattern cannot express. `lexical` is the line-scoped fallback pattern
 * used only when WASM parsing is unavailable (rules then report at low
 * confidence).
 */
export interface Rule {
  id: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  cwe: string;
  /** Docs grouping, e.g. "Command injection". */
  category: string;
  description: string;
  /** Markdown remediation guidance; contains a corrected code block. */
  remediation: string;
  referenceUrl: string;
  langs: LangId[];
  /** True when the query shape or predicate carries meaning beyond text matching. */
  semantic: boolean;
  /** tree-sitter S-expression; one or more patterns. */
  query: string;
  /** Capture name whose node anchors the reported range. */
  anchor: string;
  /** Return true to keep the match. Absent means the query alone decides. */
  predicate?: (m: Match) => boolean;
  /** Node whose range replaces the anchor's when the match needs a wider span. */
  widen?: string;
  /** Line-scoped fallback regex for lexical mode (no AST available). */
  lexical: RegExp;
  /** Skip in lexical mode when the fallback would be too noisy to be useful. */
  lexicalSkip?: boolean;
}

/** Metadata only — safe for JSON/SARIF/docs output. */
export interface RuleMeta {
  id: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  cwe: string;
  category: string;
  langs: LangId[];
  semantic: boolean;
  description: string;
  remediation: string;
  referenceUrl: string;
}

export interface ScannedFile {
  absPath: string;
  relPath: string;
  lang: LangId;
  content: string;
  lines: string[];
}

export interface ScanOptions {
  failOn: Severity;
  langs?: LangId[];
  onlyRules?: string[];
  excludeRules?: string[];
  ignoreGlobs?: string[];
  baselineFile?: string;
  quiet?: boolean;
}

export interface ScanResult {
  root: string;
  findings: Finding[];
  skipped: { file: string; note: string }[];
  filesScanned: number;
  /** "ast" when tree-sitter WASM parsed every file; "lexical" in degraded mode; "mixed" otherwise. */
  parserMode: "ast" | "lexical" | "mixed";
  parserErrors: { file: string; note: string }[];
}
