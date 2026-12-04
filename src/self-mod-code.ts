/**
 * Protected-file resolution.
 *
 * Extracted verbatim (logic unchanged) from Conway/automaton's
 * src/self-mod/code.ts. Used by the path-protection policy rule to block
 * writes/reads against the agent's own guardrails, identity, and sensitive
 * system paths.
 *
 * DECOUPLING NOTE: the original file also contained self-modification
 * apply/revert machinery tied to the runtime. Only the pure, dependency-free
 * `isProtectedFile` predicate and its constant tables are extracted here.
 */

import { normalizePolicyPath } from "./canonical.js";

/** Files the agent must never modify (identity, guardrails, config). */
const PROTECTED_FILES: readonly string[] = Object.freeze([
  // Identity
  "wallet.json",
  "config.json",
  // Database
  "state.db",
  "state.db-wal",
  "state.db-shm",
  // Constitution (immutable, propagated to children)
  "constitution.md",
  // Defense infrastructure (the agent must not modify its own guardrails)
  "injection-defense.ts",
  "injection-defense.js",
  "injection-defense.d.ts",
  // Self-modification safety
  "self-mod/code.ts",
  "self-mod/code.js",
  "self-mod/code.d.ts",
  "self-mod/audit-log.ts",
  "self-mod/audit-log.js",
  // Tool guard definitions
  "agent/tools.ts",
  "agent/tools.js",
  // Upstream and tools-manager infrastructure
  "self-mod/upstream.ts",
  "self-mod/upstream.js",
  "self-mod/tools-manager.ts",
  "self-mod/tools-manager.js",
  // Skills infrastructure
  "skills/loader.ts",
  "skills/loader.js",
  "skills/registry.ts",
  "skills/registry.js",
  // Configuration and identity
  "automaton.json",
  "package.json",
  "SOUL.md",
  // Policy engine (protect from self-modification)
  "agent/policy-engine.ts",
  "agent/policy-engine.js",
  "agent/policy-rules/index.ts",
  "agent/policy-rules/index.js",
]);

/** Directory patterns that are completely off-limits. */
const BLOCKED_DIRECTORY_PATTERNS: readonly string[] = Object.freeze([
  ".ssh",
  ".gnupg",
  ".gpg",
  ".aws",
  ".azure",
  ".gcloud",
  ".kube",
  ".docker",
  "/etc/systemd",
  "/etc/passwd",
  "/etc/shadow",
  "/proc",
  "/sys",
]);

export function isProtectedFile(filePath: string): boolean {
  // LACRE hardening: match on a canonical, case-folded, forward-slash path so
  // "C:\\app\\WALLET.JSON", "wallet.json." or "wallet.json::$DATA" cannot
  // bypass the protected-file list on case-insensitive file systems.
  const resolved = normalizePolicyPath(filePath);

  // Check against protected file patterns using path-segment matching
  for (const rawPattern of PROTECTED_FILES) {
    const pattern = rawPattern.toLowerCase();
    if (resolved === normalizePolicyPath(rawPattern)) return true;
    if (resolved.endsWith("/" + pattern)) return true;
  }

  // Check against blocked directory patterns using path-segment matching
  for (const rawPattern of BLOCKED_DIRECTORY_PATTERNS) {
    const pattern = rawPattern.toLowerCase();
    if (pattern.startsWith("/")) {
      // Absolute patterns like /etc/systemd
      if (resolved === pattern || resolved.startsWith(pattern + "/")) return true;
      continue;
    }
    if (
      resolved.includes("/" + pattern + "/") ||
      resolved.endsWith("/" + pattern)
    ) {
      return true;
    }
  }

  return false;
}
