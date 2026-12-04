/**
 * Wire types for the guardrails HTTP API.
 *
 * The request mirrors the shape the PolicyEngine needs, but flattened and
 * JSON-safe. The `context.db` handle is injected server-side (the caller never
 * sends a DB); rate-limit rules run against the server's own audit database.
 */

import type {
  RiskLevel,
  ToolCategory,
  InputSource,
  PolicyAction,
  AuthorityLevel,
} from "@aragao/agent-guardrails";

/**
 * A tool descriptor as sent over the wire.
 *
 * riskLevel/category are accepted for backward compatibility but IGNORED for
 * registered tools: the server-side tool registry is authoritative.
 */
export interface WireTool {
  name: string;
  description?: string;
  riskLevel?: RiskLevel;
  category?: ToolCategory;
}

/**
 * Optional spend snapshot. It can only make limits stricter: the server uses
 * max(server-recorded spend, snapshot).
 */
export interface WireSpendSnapshot {
  hourlyByCategory?: Partial<Record<string, number>>;
  dailyByCategory?: Partial<Record<string, number>>;
}

export interface EvaluateRequestBody {
  tool: WireTool;
  args: Record<string, unknown>;
  inputSource?: InputSource;
  turnToolCallCount?: number;
  /** Optional caller-provided spend state; defaults to zero if omitted. */
  spend?: WireSpendSnapshot;
  /** Optional turn id, stored with the audit row. */
  turnId?: string;
}

export interface EvaluateResponseBody {
  action: PolicyAction;
  reasonCode: string;
  humanMessage: string;
  riskLevel: RiskLevel;
  authorityLevel: AuthorityLevel;
  toolName: string;
  /** SHA-256 of the tool args (from the engine). */
  argsHash: string;
  rulesEvaluated: string[];
  rulesTriggered: string[];
  /** Engine decision timestamp (ISO). */
  timestamp: string;
  /** Server audit fields (calculator-style provenance). */
  requestHash: string;
  servedAt: string;
  version: string;
}
