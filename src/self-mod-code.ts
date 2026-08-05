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

import path from "path";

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
  const resolved = path.resolve(filePath);

  // Check against protected file patterns using path-segment matching
  for (const pattern of PROTECTED_FILES) {
    const patternResolved = path.resolve(pattern);
    // Exact match on resolved paths
    if (resolved === patternResolved) return true;
    // Match by path suffix: the resolved path ends with /pattern
    if (resolved.endsWith(path.sep + pattern)) return true;
    // Also check multi-segment patterns (e.g., "self-mod/code.ts")
    if (
      pattern.includes("/") &&
      resolved.endsWith(path.sep + pattern.replace(/\//g, path.sep))
    )
      return true;
  }

  // Check against blocked directory patterns using path-segment matching
  for (const pattern of BLOCKED_DIRECTORY_PATTERNS) {
    const normPattern = pattern.replace(/\//g, path.sep);
    if (
      resolved.includes(path.sep + normPattern + path.sep) ||
      resolved.endsWith(path.sep + normPattern) ||
      resolved === normPattern
    ) {
      return true;
    }
    // Handle absolute patterns like /etc/systemd
    if (pattern.startsWith("/")) {
      const absPattern = path.resolve(pattern);
      if (resolved.startsWith(absPattern)) {
        return true;
      }
    }
  }

  return false;
}
