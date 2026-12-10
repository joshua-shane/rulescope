import path from "node:path";
import crypto from "node:crypto";

export const VERSION = "0.1.0";

/** Build 0-based line-start offsets for an offset→position index. */
export function lineStarts(text: string): number[] {
  const starts = [0];
  for (let i = 0; i < text.length; i++) {
    if (text[i] === "\n") starts.push(i + 1);
  }
  return starts;
}

export function snippetAt(lines: string[], line: number, max = 160): string {
  const raw = lines[line - 1] ?? "";
  const trimmed = raw.trim();
  return trimmed.length > max ? trimmed.slice(0, max - 1) + "…" : trimmed;
}

/** Small glob matcher: ** (across separators), *, ? on /-normalised paths. */
export function globMatch(glob: string, relPath: string): boolean {
  const g = glob.replace(/\\/g, "/");
  const p = relPath.replace(/\\/g, "/");
  let out = "^";
  for (let i = 0; i < g.length; i++) {
    const c = g[i];
    if (c === "*") {
      if (g[i + 1] === "*") {
        i++;
        if (g[i + 1] === "/") {
          i++;
          out += "(?:.*/)?";
        } else out += ".*";
      } else out += "[^/]*";
    } else if (c === "?") out += "[^/]";
    else out += c.replace(/[.+^${}()|[\]\\]/g, "\\$&");
  }
  return new RegExp(out + "$").test(p);
}

/** Repo-relative display path with forward slashes. */
export function relPath(root: string, abs: string): string {
  return path.relative(root, abs).split(path.sep).join("/");
}

/** Stable short fingerprint used for baseline entries. */
export function shaLikeFingerprint(parts: string[]): string {
  return crypto.createHash("sha256").update(parts.join("\n")).digest("hex").slice(0, 32);
}

export function severityRank(s: string): number {
  const order = ["info", "low", "medium", "high", "critical"];
  const i = order.indexOf(s);
  return i === -1 ? -1 : i;
}

/**
 * Shannon entropy in bits per character. Used by the hardcoded-secret rule to
 * tell random-looking literals from prose. (Self-use of MD5 here is a stable
 * redaction id, not a security decision — which is exactly the distinction
 * CRY-001 teaches.)
 */
export function entropyOf(value: string): number {
  if (value.length === 0) return 0;
  const freq = new Map<string, number>();
  for (const ch of value) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of freq.values()) {
    const p = n / value.length;
    h -= p * Math.log2(p);
  }
  return h;
}
