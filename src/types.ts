/**
 * agent-guardrails — Core Types
 *
 * Extracted from Conway/automaton and decoupled from the runtime.
 * These types describe the deterministic policy layer ONLY. No wallet,
 * inference, or Conway-platform types are present.
 *
 * DECOUPLING NOTE:
 *   In the original runtime, ToolContext carried the full agent graph
 *   (identity, conway client, inference client, social, db). The policy
 *   rules only ever read `context.db` as a carrier for a raw better-sqlite3
 *   handle (used by rate-limit rules to query the policy_decisions table).
 *   ToolContext is therefore slimmed to `{ db?: DbCarrier }` here.
 */

import type Database from "better-sqlite3";

// ─── Risk / classification ───────────────────────────────────────

/** Risk level for tool classification. */
export type RiskLevel = "safe" | "caution" | "dangerous" | "forbidden";

/** Category of the tool being evaluated. */
export type ToolCategory =
  | "vm"
  | "conway"
  | "self_mod"
  | "financial"
  | "survival"
  | "skills"
  | "git"
  | "registry"
  | "replication"
  | "memory"
  | "other";

/** Who initiated the action (drives authority derivation). */
export type InputSource =
  | "heartbeat"
  | "creator"
  | "agent"
  | "system"
  | "wakeup";

// ─── Tool + context (decoupled) ──────────────────────────────────

/**
 * Minimal DB carrier. Rate-limit rules resolve a raw better-sqlite3
 * handle from either `.raw` or a `rawDb` escape hatch. Both are optional
 * so the engine degrades safely (rate rules deny with DB_UNAVAILABLE
 * rather than throw) when no DB is supplied.
 */
export interface DbCarrier {
  raw?: Database.Database;
}

/**
 * Slimmed tool-execution context. The original runtime shape carried the
 * full agent graph; the policy layer only needs a DB carrier.
 */
export interface ToolContext {
  db?: DbCarrier;
  /** Escape hatch: some call sites pass the raw handle directly. */
  rawDb?: Database.Database;
}

/**
 * Tool descriptor as seen by the policy engine. `execute` is optional here
 * because the engine never invokes it — it only reads name/category/risk.
 */
export interface AutomatonTool {
  name: string;
  description?: string;
  parameters?: Record<string, unknown>;
  execute?: (
    args: Record<string, unknown>,
    context: ToolContext,
  ) => Promise<string>;
  riskLevel: RiskLevel;
  category: ToolCategory;
}

// ─── Policy engine ───────────────────────────────────────────────

export type PolicyAction = "allow" | "deny" | "quarantine";

export type AuthorityLevel = "system" | "agent" | "external";

export type ToolSelector =
  | { by: "name"; names: string[] }
  | { by: "category"; categories: ToolCategory[] }
  | { by: "risk"; levels: RiskLevel[] }
  | { by: "all" };

export interface PolicyRule {
  id: string;
  description: string;
  priority: number;
  appliesTo: ToolSelector;
  evaluate(request: PolicyRequest): PolicyRuleResult | null;
}

export interface PolicyRequest {
  tool: AutomatonTool;
  args: Record<string, unknown>;
  context: ToolContext;
  turnContext: {
    inputSource: InputSource | undefined;
    turnToolCallCount: number;
    sessionSpend: SpendTrackerInterface;
  };
}

export interface PolicyRuleResult {
  rule: string;
  action: PolicyAction;
  reasonCode: string;
  humanMessage: string;
}

export interface PolicyDecision {
  action: PolicyAction;
  reasonCode: string;
  humanMessage: string;
  riskLevel: RiskLevel;
  authorityLevel: AuthorityLevel;
  toolName: string;
  argsHash: string;
  rulesEvaluated: string[];
  rulesTriggered: string[];
  timestamp: string;
}

// ─── Spend tracking ──────────────────────────────────────────────

export type SpendCategory = "transfer" | "x402" | "inference" | "other";

export interface SpendTrackerInterface {
  recordSpend(entry: SpendEntry): void;
  getHourlySpend(category: SpendCategory): number;
  getDailySpend(category: SpendCategory): number;
  getTotalSpend(category: SpendCategory, since: Date): number;
  checkLimit(
    amount: number,
    category: SpendCategory,
    limits: TreasuryPolicy,
  ): LimitCheckResult;
  pruneOldRecords(retentionDays: number): number;
}

export interface SpendEntry {
  toolName: string;
  amountCents: number;
  recipient?: string;
  domain?: string;
  category: SpendCategory;
}

export interface LimitCheckResult {
  allowed: boolean;
  reason?: string;
  currentHourlySpend: number;
  currentDailySpend: number;
  limitHourly: number;
  limitDaily: number;
}

export interface TreasuryPolicy {
  maxSingleTransferCents: number;
  maxHourlyTransferCents: number;
  maxDailyTransferCents: number;
  minimumReserveCents: number;
  maxX402PaymentCents: number;
  x402AllowedDomains: string[];
  transferCooldownMs: number;
  maxTransfersPerTurn: number;
  maxInferenceDailyCents: number;
  requireConfirmationAboveCents: number;
}

export const DEFAULT_TREASURY_POLICY: TreasuryPolicy = {
  maxSingleTransferCents: 5000,
  maxHourlyTransferCents: 10000,
  maxDailyTransferCents: 25000,
  minimumReserveCents: 1000,
  maxX402PaymentCents: 100,
  x402AllowedDomains: ["conway.tech"],
  transferCooldownMs: 0,
  maxTransfersPerTurn: 2,
  maxInferenceDailyCents: 50000,
  requireConfirmationAboveCents: 1000,
};

// ─── Persistence row shapes ──────────────────────────────────────

export interface PolicyDecisionRow {
  id: string;
  turnId: string | null;
  toolName: string;
  toolArgsHash: string;
  riskLevel: RiskLevel;
  decision: PolicyAction;
  rulesEvaluated: string; // JSON string
  rulesTriggered: string; // JSON string
  reason: string;
  latencyMs: number;
}

export interface SpendTrackingRow {
  id: string;
  toolName: string;
  amountCents: number;
  recipient: string | null;
  domain: string | null;
  category: SpendCategory;
  windowHour: string; // ISO hour: '2026-02-19T14'
  windowDay: string; // ISO date: '2026-02-19'
}

// ─── Injection defense ───────────────────────────────────────────

export type ThreatLevel = "low" | "medium" | "high" | "critical";

export type SanitizationMode =
  | "social_message" // Full injection defense
  | "social_address" // Alphanumeric + 0x prefix only
  | "tool_result" // Strip prompt boundaries, limit size
  | "skill_instruction"; // Strip tool call syntax, add framing

export interface SanitizedInput {
  content: string;
  blocked: boolean;
  threatLevel: ThreatLevel;
  checks: InjectionCheck[];
}

export interface InjectionCheck {
  name: string;
  detected: boolean;
  details?: string;
}
