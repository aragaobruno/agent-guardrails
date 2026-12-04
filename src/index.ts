/**
 * @aragao/agent-guardrails
 *
 * Deterministic policy layer for LLM agents. Extracted and decoupled from
 * Conway/automaton. Zero LLM calls in the decision path; every decision is
 * auditable (SHA-256 arg hash + timestamp + rules triggered).
 */

import type Database from "better-sqlite3";
import { PolicyEngine } from "./policy-engine.js";
import { createDefaultRules } from "./policy-rules/index.js";
import {
  SqliteDecisionSink,
  NullDecisionSink,
  initGuardrailsSchema,
  type DecisionSink,
} from "./persistence/sqlite.js";
import {
  DEFAULT_TREASURY_POLICY,
  type PolicyRule,
  type TreasuryPolicy,
} from "./types.js";

// ─── Core exports ────────────────────────────────────────────────

export {
  PolicyEngine,
  AuditWriteError,
  type PolicyEngineOptions,
} from "./policy-engine.js";
export {
  canonicalJson,
  normalizePolicyPath,
  policyBasename,
} from "./canonical.js";
export { isExternalSource } from "./policy-rules/authority.js";
export { SpendTracker } from "./spend-tracker.js";
export {
  sanitizeInput,
  sanitizeToolResult,
} from "./injection-defense.js";
export { isProtectedFile } from "./self-mod-code.js";

// Persistence
export {
  SqliteDecisionSink,
  NullDecisionSink,
  initGuardrailsSchema,
  insertPolicyDecision,
  insertSpendRecord,
  getSpendByWindow,
  pruneSpendRecords,
  GUARDRAILS_SCHEMA,
  type DecisionSink,
} from "./persistence/sqlite.js";

// Rules
export {
  createDefaultRules,
} from "./policy-rules/index.js";
export { createValidationRules } from "./policy-rules/validation.js";
export { createCommandSafetyRules } from "./policy-rules/command-safety.js";
export { createPathProtectionRules } from "./policy-rules/path-protection.js";
export { createFinancialRules } from "./policy-rules/financial.js";
export { createAuthorityRules } from "./policy-rules/authority.js";
export { createRateLimitRules } from "./policy-rules/rate-limits.js";

// Types
export * from "./types.js";

// ─── Convenience factory ─────────────────────────────────────────

export interface CreateGuardrailsOptions {
  /**
   * A raw better-sqlite3 Database. When provided, the guardrails schema is
   * initialized on it and a SqliteDecisionSink is used. Required if you use
   * the default rate-limit rules (they query policy_decisions).
   */
  db?: Database.Database;
  /** Override the decision sink directly. Takes precedence over `db`. */
  sink?: DecisionSink;
  /** Override the rule set. Defaults to all built-in rules. */
  rules?: PolicyRule[];
  /** Treasury policy for financial rules. Defaults to DEFAULT_TREASURY_POLICY. */
  treasuryPolicy?: TreasuryPolicy;
  /** "No evidence, no action": logDecision() throws if persistence fails. */
  strictAudit?: boolean;
}

/**
 * Build a ready-to-use PolicyEngine. If `db` is supplied, the guardrails
 * schema is created idempotently.
 */
export function createGuardrails(
  opts: CreateGuardrailsOptions = {},
): PolicyEngine {
  const treasury = opts.treasuryPolicy ?? DEFAULT_TREASURY_POLICY;
  const rules = opts.rules ?? createDefaultRules(treasury);

  let sink: DecisionSink;
  if (opts.sink) {
    sink = opts.sink;
  } else if (opts.db) {
    initGuardrailsSchema(opts.db);
    sink = new SqliteDecisionSink(opts.db);
  } else {
    sink = new NullDecisionSink();
  }

  return new PolicyEngine(sink, rules, { strictAudit: opts.strictAudit });
}
