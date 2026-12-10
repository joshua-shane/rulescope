/**
 * rulescope public API — CLI consumers import the binary; embedders import this.
 */
export type { Finding, Rule, RuleMeta, ScanOptions, ScanResult, Severity, Confidence, LangId, Match } from "./types.js";
export { SEVERITY_ORDER } from "./types.js";
export { ALL_RULES, allRuleMeta, rulesForLang, ruleById } from "./registry.js";
export { scan, failing } from "./engine.js";
export { formatJson, formatSarif, formatTable } from "./formatters.js";
export { astAvailable } from "./parse.js";
export { collectSuppressions, loadBaseline, writeBaseline } from "./suppress.js";
export { VERSION } from "./util.js";
