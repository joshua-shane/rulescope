// README evidence: the same-line pair. Run with `node scripts/demo-pair.mjs`.
import { scanSource } from "../dist/engine.js";

const code = [
  "function listNotes(owner) {",
  '  db.query("SELECT * FROM notes WHERE owner = $1", [owner]); // safe: bound parameter',
  '  db.query("SELECT * FROM notes WHERE owner=" + owner); // unsafe: string built at runtime',
  "}",
].join("\n");

for (const f of await scanSource(code, "js")) {
  console.log(`${f.ruleId}  ${f.severity}  line ${f.line}:${f.column}  ${f.snippet.slice(0, 44)}…`);
}
