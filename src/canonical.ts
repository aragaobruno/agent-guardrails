/**
 * Canonicalization helpers (added for LACRE hardening).
 *
 * - canonicalJson(): deterministic JSON (recursively sorted object keys,
 *   no whitespace). The same logical value always yields the same bytes,
 *   regardless of key insertion order. Used for argsHash.
 * - normalizePolicyPath(): canonical, case-folded, forward-slash path used
 *   by path rules, so Windows-style bypasses (backslashes, letter case,
 *   trailing dots/spaces, NTFS alternate data streams) cannot dodge matching.
 */

import path from "path";

export function canonicalJson(value: unknown): string {
  return JSON.stringify(sortValue(value));
}

function sortValue(value: unknown): unknown {
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((v) => (v === undefined ? null : sortValue(v)));
  }
  if (typeof (value as { toJSON?: unknown }).toJSON === "function") {
    return sortValue((value as { toJSON: () => unknown }).toJSON());
  }
  const out: Record<string, unknown> = {};
  for (const key of Object.keys(value as Record<string, unknown>).sort()) {
    const v = (value as Record<string, unknown>)[key];
    if (v === undefined || typeof v === "function" || typeof v === "symbol") {
      continue;
    }
    out[key] = sortValue(v);
  }
  return out;
}

/**
 * Canonical form of a path for policy matching:
 *   - backslashes → forward slashes
 *   - resolved against cwd (absolute), dot segments removed
 *   - NTFS alternate data streams stripped ("file.json::$DATA" → "file.json")
 *   - trailing dots/spaces stripped per segment (Windows ignores them)
 *   - lower-cased (Windows/macOS file systems are case-insensitive)
 */
export function normalizePolicyPath(filePath: string): string {
  const slashed = filePath.replace(/\\/g, "/");
  const isWinAbs = /^[a-zA-Z]:\//.test(slashed);
  let resolved: string;
  if (isWinAbs) {
    resolved = path.posix.normalize(slashed);
  } else {
    const base = process.cwd().replace(/\\/g, "/");
    resolved = slashed.startsWith("/")
      ? path.posix.normalize(slashed)
      : path.posix.normalize(`${base}/${slashed}`);
  }
  const segments = resolved.split("/").map((seg, idx) => {
    if (idx === 0 && /^[a-zA-Z]:$/.test(seg)) return seg;
    let s = seg;
    const adsIdx = s.indexOf(":");
    if (adsIdx > 0) s = s.slice(0, adsIdx);
    s = s.replace(/[. ]+$/g, (m) => (s === m ? m : ""));
    return s;
  });
  return segments.join("/").toLowerCase();
}

export function policyBasename(filePath: string): string {
  const norm = normalizePolicyPath(filePath);
  const idx = norm.lastIndexOf("/");
  return idx >= 0 ? norm.slice(idx + 1) : norm;
}
