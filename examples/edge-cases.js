// rulescope fixture — parser torture. The engine must scan this file without
// crashing: valid-but-awful syntax plus genuinely broken syntax that exercises
// tree-sitter's ERROR/MISSING recovery. Findings here are incidental; the
// contract is "the parser survives".
const café = { 变量: "value", "ключ": 1 };
const 🚀_launch = [1, 2, 3].map((x) => x * 2);

// Deeply nested expression: 40 levels of parentheses and ternaries.
const deep = ((((1 + 2) * (3 - (4 / (5 % (6 ** (7 + (8 * (9 - (1 + (2 * (3 + (4 + (5 + (6 + (7 + (8 + (9 + (1 + (2 + (3 + (4 + (5 + (6 + (7 + (8 + (9 + (1 + (2 + (3 + (4 + (5 + 6))))))))))))))))))))))))))))))))))))))
  ? a ? b ? c ? d ? e : f : g : h
  : i);

// Comments inside arguments, on one line and between elements.
db.query(/* inline before arg */ "SELECT 1" /* after */, [1 /* in array */, /* before */ 2]);
spawn(
  "git", // trailing after element
  ["commit", /* inside array */ "-m"],
  /* between */ { cwd: "." }
);

const weird = String.raw`back\tab ${`nested ${`${deeper}`}`}`;
const tagged = myTag`a ${b} c ${d} e`;
const opt = a?.b?.[c?.d]?.(e);
const nullish = x ?? y ?? z;
const spread = { ...obj, ["computed" + key]: value, get getter() { return 1; }, #private = 2 };
function* gen() { yield* other; for await (const chunk of stream) void chunk; }
label: for (;;) break label;

// Regexes that stress tokenization, including an escaped slash.
const slashes = /a\/b[/]c/gimsuy;
const classes = /[\][\\]/;

// Module-level await and import attributes.
const data = await import("./data.json", { with: { type: "json" } });

// --- intentionally broken below: missing parens, stray tokens, unclosed template
function broken( {
  const x = `unclosed
db.query("SELECT 1"
}
!!! @@ $$
console.log((1 +
