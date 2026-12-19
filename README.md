<img src="assets/header.svg" width="100%" alt="rulescope by Joshua Shane — Cybersecurity x Fintech"/>

# rulescope

A lightweight SAST rule engine for JavaScript (and best-effort TypeScript) that
runs **tree-sitter queries against real syntax trees** — 27 explainable rules
with CWE mappings, precise node ranges, SARIF output, inline suppressions and
baselines. Pure WASM: `npm install` is the entire setup. No node-gyp, no native
binaries, no container.

```
npm install            # then: npm run build
node dist/cli.js examples/vulnerable.js   # exit 1: findings at/above medium
node dist/cli.js examples/safe.js         # exit 0: the false-positive contract
```

## "Isn't a regex SAST engine just grep with extra steps?"

Yes — and that objection is exactly why this project parses code with
tree-sitter instead of matching text. A regex cannot know that on two adjacent
identical-looking lines, one query call is safe and the other is injection:

```
$ node scripts/demo-pair.mjs          # real output, this repository
function listNotes(owner) {
  db.query("SELECT * FROM notes WHERE owner = $1", [owner]); // safe: bound parameter
  db.query("SELECT * FROM notes WHERE owner=" + owner); // unsafe: string built at runtime
}

SQL-001  high  line 3:6  db.query("SELECT * FROM notes WHERE owner=" …
SQL-002  critical  line 3:6  db.query("SELECT * FROM notes WHERE owner=" …
```

Line 2 produced nothing and line 3 produced two findings. That split comes from
the query engine asking the tree: *is the first argument a `binary_expression`
whose operands include an identifier that is a formal parameter of an enclosing
function?* The answer changes per node kind and per binding — text is
identical-shaped on both lines.

Concretely, what ships is [`web-tree-sitter`](https://www.npmjs.com/package/web-tree-sitter)
(WASM runtime) plus prebuilt grammar blobs from
[`@vscode/tree-sitter-wasm`](https://www.npmjs.com/package/@vscode/tree-sitter-wasm)
(JavaScript + TypeScript, ABI 15). Both are ordinary npm dependencies; the
native `tree-sitter` package (node-gyp compilation, perennial Windows pain) is
**not** used anywhere. Every rule is a declarative object: a tree-sitter
S-expression, an optional JS predicate, metadata, and — for the case where WASM
genuinely cannot run — a line-scoped lexical fallback.

**Honesty note, stated plainly:** the primary path is real AST analysis and it
is what CI runs (`parserMode: "ast"` is asserted by the test suite). The lexical
fallback exists but is a degraded mode: it forces `confidence: "low"` on every
finding and prints a banner. A rule is only counted as semantic here if its
query shape or predicate carries the judgement — 27 of 27, verified by
`tests/rules.test.js`.

## What this is not (non-goals)

The credibility of a scanner lives in what it refuses to claim:

- **No dataflow/taint analysis across function boundaries.** Each rule sees one
  expression or one statement tree. `const p = req.body.path;` … thirty lines
  later `fs.readFile(p)` … — rulescope will not connect them. Rules like
  PAT-001/RED-001/LOG-001 are therefore **pattern-local heuristics**: they fire
  when attacker-shaped data (`req.params`, `req.body`, function parameters) is
  *directly* inside the risky expression, and they miss longer journeys that a
  commercial taint engine would follow. This is the real gap versus CodeQL and
  the reason several rules report `confidence: medium/low` instead of claiming
  certainty.
- **Rules are language-version specific.** They are written against
  tree-sitter-javascript grammar node names and against Node/Express API shapes
  as of 2026. Renamed sinks or new framework idioms need new rules, not new
  regexes.
- **It is not a vulnerability database.** rulescope finds no CVEs, no advisory
  matches and no dependency issues (see [dep-gate](https://github.com/joshua-shane/dep-gate) for that). It finds code patterns.
- **"Passing" means "no rule matched", not "secure."** 27 rules cannot express
  your business logic, your auth model, or the other ~900 CWEs. Treat exit 0 as
  a cheap, fast signal — never as a guarantee.

## Verified output (real, this machine)

`node dist/cli.js --no-color examples/vulnerable.js` (trimmed to the first findings of each kind; 36 findings total across 27 rules):

```text
vulnerable.js
  HIGH     CMD-001  24:3    Command executed with non-literal input (CWE-78)
    │ exec("git log " + branch, () => {});
  CRITICAL CMD-002  29:3    Shell enabled for dynamically built command (CWE-78)
    │ spawn("sh", ["-c", "rm -rf " + target], { shell: true });
  HIGH     SQL-001  34:13   SQL string built at runtime (CWE-89)
    │ return db.query("SELECT * FROM notes WHERE owner=" + owner);
  CRITICAL SQL-002  34:13   Request- or parameter-derived value interpolated into SQL (CWE-89)
    │ return db.query("SELECT * FROM notes WHERE owner=" + owner);
  CRITICAL EVL-001  45:3    Dynamic code execution with runtime input (CWE-95)
    │ eval(code);
  HIGH     DES-001  51:20   Unsafe deserialization of runtime data (CWE-502)
    │ return serialize.unserialize(blob);
  CRITICAL DES-002  60:10   Untrusted HTTP response deserialized as code (CWE-502)
    │ return eval(await resp.text());
  MEDIUM   BND-001  76:15   Buffer/array index taken straight from request data (CWE-129)
    │ return rows[req.query.offset];
  MEDIUM   CRY-001  86:17   Weak hash algorithm (CWE-327)
    │ return crypto.createHash("md5").update(password).digest("hex");
  CRITICAL SEC-001  105:14  Hardcoded secret in string literal (CWE-798)
    │ export const deployToken = "a7Fk29dQ4mZx8Lp1R6tN3wYb5cE0gH";
  HIGH     TLS-002  115:13  Global TLS verification disabled via environment (CWE-295)
    │ process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
  HIGH     PRO-001  133:3   Prototype pollution write (CWE-1321)
    │ cfg["__proto__"].role = req.body.role;
  MEDIUM   RED-001  149:7   Open redirect from runtime value (CWE-601)
    │ res.redirect(post.nextUrl);
  LOW      LOG-001  159:11  User input concatenated into log output (CWE-117)
    │ console.log("login attempt from " + req.headers["user-agent"]);

36 finding(s): 10 critical, 14 high, 10 medium, 2 low
```

The full run (exit 1), `examples/safe.js` (exit 0, `No findings.`) and the per-rule
coverage gate (`node scripts/rule-coverage.mjs` → *all 27 rules fire*) are CI steps.
Columns are 1-based `line:column` of the offending node, not the line start —
that is what "explainable ranges" means: the finding points at the *method name*
or the *interpolated argument*, and `endLine` spans the call.

## Rules (27)

Full reference generated from the registry: **[docs/RULES.md](docs/RULES.md)**
(`npm run docs:rules`; CI fails on drift). `rulescope rules` prints this list.

| Category | Rules | CWEs |
| --- | --- | --- |
| Command injection | CMD-001 non-literal command · CMD-002 shell:true + dynamic | 78 |
| SQL injection | SQL-001 runtime-built statement · SQL-002 request/parameter interpolation | 89 |
| Code injection | EVL-001 eval / new Function / vm with runtime input | 95 |
| Unsafe deserialization | DES-001 unserialize-style sinks + dynamic require · DES-002 untrusted **response** into code sink | 502 |
| Path traversal | PAT-001 runtime-built fs path · PAT-002 request field into fs/sendFile | 22 |
| Bounds & allocation | BND-001 request-derived index · BND-002 request-sized allocation | 129, 789 |
| Weak cryptography | CRY-001 md5/sha1 · CRY-002 weak/ECB/deprecated cipher · CRY-003 static IV · RND-001 Math.random token | 327, 326, 1204, 330 |
| Secrets | SEC-001 hardcoded credential literal | 798 |
| Transport security | TLS-001 rejectUnauthorized:false · TLS-002 NODE_TLS_REJECT_UNAUTHORIZED · XML-001 XXE parser options | 295, 611 |
| Denial of service | RDX-001 nested-quantifier regex · RDX-002 RegExp from runtime input | 1333, 625 |
| Integrity | PRO-001 `__proto__` / `constructor.prototype` / request-keyed writes | 1321 |
| Web framework | CORS-001 permissive origin · AUTH-001 route without auth middleware · RED-001/002 open redirect · LOG-001 log injection | 942, 306, 601, 117 |

Every rule: severity, confidence, real CWE id, remediation guidance with a
code block, reference URL, and a lexical fallback pattern.

## CLI

```
rulescope [scan] [PATH]                 scan a dir or file (default .)
rulescope rules [--json]                list the registry

--help -h        --version -v           --quiet           --no-color
--json                                 shorthand for --format json
--format         table | json | sarif
--fail-on        critical|high|medium|low|info   (default medium)
--lang           js | ts   (python, go, java are roadmap — refused with exit 2)
--config FILE    .rulescope.json is picked up automatically
--ignore GLOB    repeatable
--only-rule ID   repeatable
--exclude-rule ID repeatable
--baseline FILE            hide findings matching a stored baseline
--write-baseline FILE      write current findings as a baseline
```

**Exit codes:** `0` clean (nothing at/above `--fail-on`) · `1` findings at or
above the threshold · `2` usage or internal error. The threshold, not the mere
presence of low-severity findings, decides the gate.

### Config file (`.rulescope.json`)

| Key | Type | Meaning |
| --- | --- | --- |
| `failOn` | severity | gate threshold |
| `langs` | `["js","ts"]` | languages to scan |
| `ignore` | string[] | path globs to skip |
| `onlyRules` / `excludeRules` | string[] | rule filters |
| `baseline` | path | baseline file to apply |
| `format` | `table\|json\|sarif` | default output |
| `quiet` | bool | hide skip notes |
| `color` | bool | ANSI colors |

CLI flags override the file.

## Suppression & baselining

`rulescope:ignore RULE_ID [reason]` — placement matters and is tested both ways:

```js
// rulescope:ignore CRY-001 legacy digest, pinned by vendor contract   ← own-line: applies to the NEXT line
const h = crypto.createHash("md5").update(v).digest("hex");

const h2 = crypto.createHash("md5").update(v).digest("hex"); // rulescope:ignore CRY-001 audited once  ← trailing: applies to ITS OWN line only
```

(These are two *different* contracts, not aliases — a trailing directive must
not silently hide the next line. The test suite pins both directions.)

For bulk triage, baseline existing debt and fail only on new findings:

```
rulescope --write-baseline .rulescope-baseline.json src/   # commit once
rulescope --baseline .rulescope-baseline.json src/          # CI: new issues only
```

## GitHub Actions

```yaml
- run: npm install -g rulescope
- run: rulescope --format sarif --fail-on high . > rulescope.sarif
- uses: github/codeql-action/upload-sarif@v3
  if: always()
```

SARIF 2.1.0 maps severities to levels (`critical`/`high` → error, `medium` →
warning, `low`/`info` → note), carries `security-severity`, CWE tags, driver
rules with help URIs, and precise regions. Passing `--fail-on high` gates PRs
on what you actually care about while still uploading the rest for review.

## Development / adding a rule

See **[CONTRIBUTING.md](CONTRIBUTING.md)** for the full loop — in short: add a
declarative rule object (tree-sitter query + optional predicate + metadata +
lexical fallback) to `src/rules/*.ts`, register it, add one triggering line to
`examples/vulnerable.js` (the coverage gate fails rules that never fire), and
add a safe/unsafe pair test (`tests/rules.test.js`'s `pair()` helper is the
house style: same line shape, safe form silent, unsafe form fires). Then
`npm run docs:rules` regenerates the rule reference; CI checks the drift.

`npm test` is fully offline — grammars load once per process and every test
reuses the same WASM instance (~0.4s parse warm-up, then sub-millisecond rules).

## Comparison to the incumbents

This is not "better than" territory; it's a specific niche.

- **Semgrep** — semantically comparable intent (pattern + metavariable
  conditions), a far larger rule ecosystem, and cross-statement patterns we
  deliberately don't do. Semgrep is the right default for polyglot teams.
  rulescope's niche: zero native/container dependency through a single
  `npm install` of WASM that behaves identically on Windows dev boxes and Linux
  CI, plus rules co-authored as TypeScript objects with plain-JS predicates
  instead of a bespoke YAML DSL.
- **CodeQL** — genuine whole-program taint analysis; it finds the multi-function
  flows this README names as a non-goal, and it's much heavier (database build,
  QL compilation, GitHub-only licensing for the full engine). rulescope is the
  500ms pre-commit/PR sanity pass, not the deep audit.
- **ESLint security plugins** (e.g. `eslint-plugin-security`) — AST-based like
  us, but embedded in a linter: findings inherit lint configuration noise and
  the security ruleset is advisory (and largely unmaintained as a set).
  rulescope ships a security-only rule registry, CWE-tagged SARIF for code
  scanning, and an exit-code gate designed to be the *only* security step in a
  small repo's CI.
- **Bandit** — the honest comparison is Python-only vs JavaScript-only: Bandit
  does for Python what this does for JS/TS (AST visitors + checks, CWE-ish
  metadata). If your service is Python, use Bandit; if it's Node, this exists
  because the Node equivalents are either ESLint plugins or heavy engines.

## Fixture hygiene (no real-looking credentials anywhere)

GitHub Push Protection rejects pushes containing credential-shaped literals, so
**no contiguous credential-shaped string exists in this repository** — not in
tests, not in fixtures. The SEC-001 fixture values are high-entropy but
format-*inexact* (`"a7Fk29dQ4mZx8Lp1R6tN3wYb5cE0gH"` matches nothing real).
Format-*exact* synthetic tokens live only as fragments in `tests/values.mjs`
(`join("ghp_", rep(ALPHA, 36))`), are assembled at runtime for tests, and their
shape is proven by length/alphabet assertions in `tests/secrets.test.js`, plus a
repo-wide hygiene test that scans every tracked source file for the validators'
own credential patterns.

## Requirements & dependencies

- Node ≥ 20 (CI on 20.x and 22.x), Windows/macOS/Linux — everything is WASM +
  TypeScript; no node-gyp, no prebuilt binaries, no containers.
- Runtime deps: `web-tree-sitter` (WASM parser runtime) and
  `@vscode/tree-sitter-wasm` (MIT prebuilt grammar blobs). Dev: `typescript`,
  `@types/node`. That's the whole tree — and the tests never touch the network.

## Roadmap

Cut from 0.1.0, named instead of hidden: cross-function taint tracking (the
real step up in power); Python/Go/Java languages once rule sets there get the
same safe/unsafe-pair test discipline; incremental/diff-only scanning; a
`--baseline-pr` comment mode; custom user rules loaded from config; more web
frameworks (Fastify/NestJS route shapes).

## License

MIT — see [LICENSE](LICENSE).
