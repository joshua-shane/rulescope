# Contributing to rulescope

Everything here is a rule. Adding one is the most common contribution, so this
document starts with exactly that loop, then the general setup.

## Setup

```
npm install
npm run build
npm test          # build + the whole suite, fully offline
```

Tests run through `scripts/run-tests.mjs`, which lists `tests/*.test.js`
explicitly — `node --test "glob"` only exists on Node ≥ 21 and would break the
Node 20 job (a sibling project learned this the hard way).

## Adding a rule

Rules are declarative objects in `src/rules/*.ts`, grouped by category
(`injection.ts`, `data.ts`, `crypto.ts`, `web.ts`). One rule is four pieces:
a tree-sitter query that names the syntax shape, an optional predicate that
carries the semantic judgement, a line-scoped lexical fallback, and full
metadata. Copy the closest existing rule and keep the order below.

1. **Pick an id.** `PREFIX-NNN` with a 3–7 character uppercase prefix and three
   digits (`/^[A-Z][A-Z0-9]{1,6}-\d{3}$/` — the suppression directive parses
   ids with this exact grammar). Choose the category prefix consistently; if
   your rule creates a new category, add it to
   `scripts/generate-rules-doc.mjs`'s group order.

2. **Write the query first, not the regex.** Open a scratch script, parse a
   representative snippet with `getBundles()` and print
   `tree.rootNode.toString()` — match against the real node names, not guesses.
   Bind generous captures (`@args`, `@mod`) and let the predicate do the
   narrowing. Queries that fail to compile are reported per file as skips, so
   a broken query degrades loudly in `--json` output rather than silently.

3. **Add the predicate** (`(m: Match) => boolean`) for everything a pattern
   cannot know: is the argument a compile-time literal? Is the interpolated
   identifier a parameter of an enclosing function (`enclosingParams` in
   `src/ast.js`)? Does the path resolve to `req.body` (`containsRequest`)?
   Rules that rely on the query shape alone can omit it. Set `semantic: true`
   whenever the query structure or a predicate carries the judgement — the
   README's credibility claim depends on that number being honest.

4. **Add the lexical fallback** (`lexical: /…/`). It is used only when the WASM
   parser is unavailable (degraded mode, forced low confidence). It must fire
   on the unsafe line and, where feasible, stay silent on the safe one;
   `tests/lexical.test.js` pins representative lines.

5. **Register it** in `src/registry.ts` (`ALL_RULES`) — everything downstream
   (`rules` command, SARIF driver rules, docs, coverage gate) reads from there.

6. **Make it fire.** Add one triggering line to `examples/vulnerable.js` under
   a `// -- YOUR-001:` comment. The CI coverage gate fails if any registered
   rule never fires there, and `tests/coverage.test.js` asserts the finding
   lands within a few lines of its comment.

7. **Prove silence on the safe form.** Add a safe/unsafe pair test to
   `tests/rules.test.js` via `pair()` — this project's whole argument is that
   the same sink on two adjacent lines splits correctly. If the safe form
   genuinely triggers, tighten the predicate; if it *must* stay noisy
   (AUTH-001-style heuristics), say so in the description and set
   `confidence: "low"`.

8. **Regenerate docs:** `npm run docs:rules` (CI fails on drift).

Rules for the metadata fields: `cwe` must be a real CWE identifier from the
Mitre catalogue (tests/registry.test.js keeps a known set); `remediation` must
contain a corrected code block; `description` explains *why it matters*, not
just what matched; `referenceUrl` is a stable upstream document.

## Conventions

- TypeScript ESM (`"type": "module"`), `module: NodeNext`, strict — imports end
  in `.js`, paths come from `node:path`.
- Finding ranges are 1-based line/column; file paths are repo-relative with
  forward slashes in every output format.
- Never commit credential-shaped literals (see "Fixture hygiene" in the
  README). Tests assemble synthetic values from fragments at runtime.
- CI matrix is Node 20.x and 22.x; nothing in the test suite may touch the
  network.

## Pull requests

Keep one rule (or one bug) per PR, include the safe/unsafe pair test, and run
`npm test` plus `node scripts/rule-coverage.mjs` before opening it.
