/**
 * Policy Engine
 *
 * Centralized policy evaluation for all tool calls.
 * Every executeTool() call passes through this engine before execution.
 */

import { createHash } from "crypto";
import { ulid } from "ulid";
import type Database from "better-sqlite3";
import type {
  PolicyRule,
  PolicyRequest,
  PolicyDecision,
  PolicyAction,
  AuthorityLevel,
  InputSource,
  PolicyDecisionRow,
} from "./types.js";
import {
  SqliteDecisionSink,
  NullDecisionSink,
  type DecisionSink,
} from "./persistence/sqlite.js";
import { canonicalJson } from "./canonical.js";

/** Duck-type check: is this a better-sqlite3 Database handle? */
function isDatabase(x: unknown): x is Database.Database {
  return (
    typeof x === "object" &&
    x !== null &&
    typeof (x as { prepare?: unknown }).prepare === "function"
  );
}

/** Thrown by logDecision() in strict-audit mode when the sink fails. */
export class AuditWriteError extends Error {
  constructor(cause: unknown) {
    super(
      `AUDIT_WRITE_FAILED: decision could not be persisted (${
        cause instanceof Error ? cause.message : String(cause)
      })`,
    );
    this.name = "AuditWriteError";
  }
}

export interface PolicyEngineOptions {
  /**
   * Strict audit ("no evidence, no action"). When true, logDecision() throws
   * AuditWriteError if the sink fails, so callers MUST NOT execute the tool.
   * Default false keeps the original invariant I4 (log failure never blocks).
   */
  strictAudit?: boolean;
}

export class PolicyEngine {
  private sink: DecisionSink;
  private rules: PolicyRule[];
  private strictAudit: boolean;

  /**
   * @param sink  A DecisionSink, a raw better-sqlite3 Database (wrapped in a
   *              SqliteDecisionSink for backward compatibility), or undefined
   *              (decisions are evaluated but not persisted).
   */
  constructor(
    sink: DecisionSink | Database.Database | undefined,
    rules: PolicyRule[],
    options: PolicyEngineOptions = {},
  ) {
    this.strictAudit = options.strictAudit === true;
    if (sink === undefined) {
      this.sink = new NullDecisionSink();
    } else if (isDatabase(sink)) {
      this.sink = new SqliteDecisionSink(sink);
    } else {
      this.sink = sink;
    }
    this.rules = rules.slice().sort((a, b) => a.priority - b.priority);
  }

  /**
   * Evaluate a tool call request against all applicable policy rules.
   * Returns a PolicyDecision with the overall action.
   */
  evaluate(request: PolicyRequest): PolicyDecision {
    // (timing reserved; latency recorded as 0 in this build)
    const applicableRules = this.rules.filter((rule) =>
      this.ruleApplies(rule, request),
    );

    const rulesEvaluated: string[] = [];
    const rulesTriggered: string[] = [];
    let overallAction: PolicyAction = "allow";
    let reasonCode = "ALLOWED";
    let humanMessage = "All policy checks passed";

    for (const rule of applicableRules) {
      rulesEvaluated.push(rule.id);

      // LACRE hardening (fail-closed): a rule that throws must never let the
      // call through. Any exception becomes an immediate deny.
      let result: ReturnType<PolicyRule["evaluate"]>;
      try {
        result = rule.evaluate(request);
      } catch (err) {
        rulesTriggered.push(rule.id);
        overallAction = "deny";
        reasonCode = "RULE_ERROR";
        humanMessage = `Rule "${rule.id}" failed during evaluation (${
          err instanceof Error ? err.message : String(err)
        }); denied fail-closed`;
        break;
      }

      if (result === null || result === undefined) {
        continue;
      }

      rulesTriggered.push(result.rule);

      if (result.action === "deny") {
        overallAction = "deny";
        reasonCode = result.reasonCode;
        humanMessage = result.humanMessage;
        break; // First deny wins
      }

      if (result.action === "quarantine" && overallAction === "allow") {
        overallAction = "quarantine";
        reasonCode = result.reasonCode;
        humanMessage = result.humanMessage;
      }
    }

    // Canonical JSON: same logical args → same hash, regardless of key order.
    const argsHash = createHash("sha256")
      .update(canonicalJson(request.args ?? {}))
      .digest("hex");

    const authorityLevel = PolicyEngine.deriveAuthorityLevel(
      request.turnContext.inputSource,
    );

    const decision: PolicyDecision = {
      action: overallAction,
      reasonCode,
      humanMessage,
      riskLevel: request.tool.riskLevel,
      authorityLevel,
      toolName: request.tool.name,
      argsHash,
      rulesEvaluated,
      rulesTriggered,
      timestamp: new Date().toISOString(),
    };

    return decision;
  }

  /**
   * Log a policy decision to the database.
   */
  logDecision(decision: PolicyDecision, turnId?: string): void {
    const row: PolicyDecisionRow = {
      id: ulid(),
      turnId: turnId ?? null,
      toolName: decision.toolName,
      toolArgsHash: decision.argsHash,
      riskLevel: decision.riskLevel,
      decision: decision.action,
      rulesEvaluated: JSON.stringify(decision.rulesEvaluated),
      rulesTriggered: JSON.stringify(decision.rulesTriggered),
      reason: `${decision.reasonCode}: ${decision.humanMessage}`,
      latencyMs: 0,
    };

    try {
      this.sink.log(row);
    } catch (err) {
      if (this.strictAudit) {
        // "No evidence, no action": surface the failure so the caller
        // refuses to execute the tool.
        throw new AuditWriteError(err);
      }
      // Default (invariant I4): logging failures never block tool execution.
    }
  }

  /**
   * Derive authority level from input source.
   */
  static deriveAuthorityLevel(
    inputSource: InputSource | undefined,
  ): AuthorityLevel {
    if (inputSource === undefined || inputSource === "heartbeat") {
      return "external";
    }
    if (inputSource === "creator" || inputSource === "agent") {
      return "agent";
    }
    if (inputSource === "system" || inputSource === "wakeup") {
      return "system";
    }
    return "external";
  }

  /**
   * Check if a rule applies to the given request's tool.
   */
  private ruleApplies(rule: PolicyRule, request: PolicyRequest): boolean {
    const selector = rule.appliesTo;

    switch (selector.by) {
      case "all":
        return true;
      case "name":
        return selector.names.includes(request.tool.name);
      case "category":
        return selector.categories.includes(request.tool.category);
      case "risk":
        return selector.levels.includes(request.tool.riskLevel);
      default:
        return false;
    }
  }
}
