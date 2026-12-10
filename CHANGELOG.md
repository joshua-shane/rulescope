# Changelog

All notable changes to rulescope are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); this project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-10

Initial release.

### Added

- tree-sitter WASM rule engine (`web-tree-sitter` + prebuilt grammars from
  `@vscode/tree-sitter-wasm`) — real syntax trees, no node-gyp, no native
  binaries, no container. JavaScript is the primary language; TypeScript is
  best-effort on the same rule set.
- 27 declarative rules across 12 categories: command/SQL/code injection,
  unsafe deserialization (including untrusted-response sinks), path traversal,
  bounds & allocation, weak cryptography (hash/cipher/IV/randomness),
  hardcoded secrets, disabled TLS verification, XXE, ReDoS, prototype
  pollution, permissive CORS, missing route auth, open redirects and log
  injection. All rules carry a real CWE id and ship both a tree-sitter query
  and a line-scoped lexical fallback.
- Findings with precise node ranges: file, 1-based line, 1-based column,
  endLine, snippet, severity, confidence, remediation and reference URL.
- Output formats: human table, `--json`, SARIF 2.1.0 (`--format sarif`) with
  GitHub code-scanning severity mapping and CWE tags.
- Inline suppressions (`rulescope:ignore RULE_ID [reason]`) with a strict
  distinction between own-line (applies to the NEXT line) and trailing
  (applies to its OWN line) directives, plus baselines
  (`--write-baseline` / `--baseline`).
- CLI commands `scan` and `rules`; flags `--fail-on`, `--lang`, `--config`,
  `--ignore`, `--only-rule`, `--exclude-rule`, `--quiet`, `--no-color`.
  Exit codes: 0 clean · 1 findings at/above threshold · 2 usage/internal.
- `docs/RULES.md` generated from the rule registry (`npm run docs:rules`) with
  a CI staleness check; per-rule firing coverage gate (`npm run rule-coverage`
  equivalent in CI) so a silently dead rule fails the build.
- Fixtures: `examples/vulnerable.js` (every rule fires), `examples/safe.js`
  (zero findings — the false-positive contract), `examples/edge-cases.js`
  (parser torture cases that must not crash the scan).

[0.1.0]: https://github.com/joshua-shane/rulescope/releases/tag/v0.1.0
