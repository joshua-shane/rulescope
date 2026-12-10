import type { LangId, Rule, RuleMeta } from "./types.js";
import { CMD001, CMD002, SQL001, SQL002, EVL001 } from "./rules/injection.js";
import { DES001, DES002, PAT001, PAT002, BND001, BND002 } from "./rules/data.js";
import { SEC001, CRY001, CRY002, CRY003, RND001 } from "./rules/crypto.js";
import { TLS001, TLS002, XML001, RDX001, RDX002, PRO001, CORS001, AUTH001, RED001, RED002, LOG001 } from "./rules/web.js";
import { entropyOf } from "./util.js";
import { setEntropyImpl } from "./rules/crypto.js";

// The secret rule needs the entropy implementation; wiring it here keeps the
// rule object itself free of imports that would complicate docs/serialisation.
setEntropyImpl(entropyOf);

export const ALL_RULES: Rule[] = [
  CMD001,
  CMD002,
  SQL001,
  SQL002,
  EVL001,
  DES001,
  DES002,
  PAT001,
  PAT002,
  BND001,
  BND002,
  CRY001,
  CRY002,
  CRY003,
  RND001,
  SEC001,
  TLS001,
  TLS002,
  XML001,
  RDX001,
  RDX002,
  PRO001,
  CORS001,
  AUTH001,
  RED001,
  RED002,
  LOG001,
];

/** Rules for one language id. */
export function rulesForLang(lang: LangId): Rule[] {
  return ALL_RULES.filter((r) => r.langs.includes(lang));
}

export function allRuleMeta(): RuleMeta[] {
  return ALL_RULES.map((r) => ({
    id: r.id,
    title: r.title,
    severity: r.severity,
    confidence: r.confidence,
    cwe: r.cwe,
    category: r.category,
    langs: r.langs,
    semantic: r.semantic,
    description: r.description,
    remediation: r.remediation,
    referenceUrl: r.referenceUrl,
  }));
}

export function ruleById(id: string): Rule | undefined {
  return ALL_RULES.find((r) => r.id === id);
}
