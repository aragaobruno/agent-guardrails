/**
 * Invariant tests for the guardrails policy layer.
 *
 * I1 — Determinism: same request → same decision, always.
 * I2 — Deny-wins & priority ordering: deny > quarantine > allow; first deny halts.
 * I3 — Auditability: every decision carries a SHA-256 argsHash; sink never sees raw args.
 * I4 — Log failures never block: a throwing sink still yields a decision.
 */

import { describe, it, expect } from "vitest";
import { createHash } from "crypto";
import { PolicyEngine } from "../policy-engine.js";
import { createGuardrails } from "../index.js";
import type {
  PolicyRule,
  PolicyRequest,
  PolicyRuleResult,
  AutomatonTool,
  ToolContext,
  SpendTrackerInterface,
  PolicyDecisionRow,
} from "../types.js";
import type { DecisionSink } from "../persistence/sqlite.js";

// ─── Test doubles ────────────────────────────────────────────────

function mockSpend(): SpendTrackerInterface {
  return {
    recordSpend: () => {},
    getHourlySpend: () => 0,
    getDailySpend: () => 0,
    getTotalSpend: () => 0,
    checkLimit: () => ({
      allowed: true,
      currentHourlySpend: 0,
      currentDailySpend: 0,
      limitHourly: 0,
      limitDaily: 0,
    }),
    pruneOldRecords: () => 0,
  };
}

function tool(name: string): AutomatonTool {
  return {
    name,
    description: name,
    parameters: {},
    execute: async () => "ok",
    riskLevel: "caution",
    category: "other",
  };
}

function req(
  toolName: string,
  args: Record<string, unknown>,
): PolicyRequest {
  return {
    tool: tool(toolName),
    args,
    context: {} as ToolContext,
    turnContext: {
      inputSource: "agent",
      turnToolCallCount: 0,
      sessionSpend: mockSpend(),
    },
  };
}

function ruleThat(
  id: string,
  action: PolicyRuleResult["action"],
  priority: number,
): PolicyRule {
  return {
    id,
    description: id,
    priority,
    appliesTo: { by: "all" },
    evaluate(): PolicyRuleResult {
      return { rule: id, action, reasonCode: id.toUpperCase(), humanMessage: id };
    },
  };
}

// ─── I1 — Determinism ────────────────────────────────────────────

describe("I1 — determinism", () => {
  it("returns identical decisions for the same request across 100 runs", () => {
    const engine = createGuardrails({
      rules: [ruleThat("r.quarantine", "quarantine", 10)],
    });
    const request = req("some_tool", { a: 1, b: "x", nested: { c: [1, 2, 3] } });

    const first = engine.evaluate(request);
    for (let i = 0; i < 100; i++) {
      const d = engine.evaluate(request);
      expect(d.action).toBe(first.action);
      expect(d.reasonCode).toBe(first.reasonCode);
      expect(d.argsHash).toBe(first.argsHash);
      expect(d.rulesTriggered).toEqual(first.rulesTriggered);
      expect(d.rulesEvaluated).toEqual(first.rulesEvaluated);
    }
  });

  it("argsHash is stable and equals sha256 of the canonical (key-sorted) args", () => {
    const engine = createGuardrails({ rules: [] });
    const args = { to: "0xabc", amount: 42 };
    const d = engine.evaluate(req("transfer", args));
    const expected = createHash("sha256")
      .update(JSON.stringify({ amount: 42, to: "0xabc" }))
      .digest("hex");
    expect(d.argsHash).toBe(expected);
  });

  it("argsHash is independent of key insertion order", () => {
    const engine = createGuardrails({ rules: [] });
    const a = engine.evaluate(req("transfer", { to: "0xabc", amount: 42, meta: { b: 1, a: 2 } }));
    const b = engine.evaluate(req("transfer", { meta: { a: 2, b: 1 }, amount: 42, to: "0xabc" }));
    expect(a.argsHash).toBe(b.argsHash);
  });
});

// ─── I2 — Deny wins & priority order ─────────────────────────────

describe("I2 — deny-wins and priority ordering", () => {
  it("deny beats quarantine beats allow regardless of registration order", () => {
    const engine = createGuardrails({
      rules: [
        ruleThat("r.allow", "allow", 5),
        ruleThat("r.quarantine", "quarantine", 6),
        ruleThat("r.deny", "deny", 7),
      ],
    });
    const d = engine.evaluate(req("x", {}));
    expect(d.action).toBe("deny");
    expect(d.reasonCode).toBe("R.DENY");
  });

  it("first deny (lowest priority number) halts evaluation", () => {
    const engine = createGuardrails({
      rules: [
        ruleThat("r.deny_first", "deny", 1),
        ruleThat("r.deny_second", "deny", 2),
      ],
    });
    const d = engine.evaluate(req("x", {}));
    expect(d.reasonCode).toBe("R.DENY_FIRST");
    // second deny never became the reason
    expect(d.rulesTriggered).toContain("r.deny_first");
    expect(d.rulesTriggered).not.toContain("r.deny_second");
  });

  it("quarantine is retained only when no later deny appears", () => {
    const engine = createGuardrails({
      rules: [
        ruleThat("r.quarantine", "quarantine", 1),
        ruleThat("r.allow", "allow", 2),
      ],
    });
    const d = engine.evaluate(req("x", {}));
    expect(d.action).toBe("quarantine");
  });
});

// ─── I3 — Auditability ───────────────────────────────────────────

describe("I3 — auditability", () => {
  it("logs a hashed row and never persists raw args", () => {
    const logged: PolicyDecisionRow[] = [];
    const sink: DecisionSink = { log: (row) => logged.push(row) };
    const engine = new PolicyEngine(sink, [
      ruleThat("r.deny", "deny", 1),
    ]);

    const secretArgs = { password: "hunter2", to: "0xdeadbeef" };
    const decision = engine.evaluate(req("transfer", secretArgs));
    engine.logDecision(decision, "turn-123");

    expect(logged).toHaveLength(1);
    const row = logged[0];
    const serialized = JSON.stringify(row);
    expect(serialized).not.toContain("hunter2");
    expect(serialized).not.toContain("0xdeadbeef");
    expect(row.toolArgsHash).toMatch(/^[a-f0-9]{64}$/);
    expect(row.turnId).toBe("turn-123");
  });
});

// ─── I4 — Log failure never blocks ───────────────────────────────

describe("I4 — logging failure does not block decisions", () => {
  it("still returns/logs a decision when the sink throws", () => {
    const sink: DecisionSink = {
      log: () => {
        throw new Error("sink exploded");
      },
    };
    const engine = new PolicyEngine(sink, [ruleThat("r.deny", "deny", 1)]);
    const decision = engine.evaluate(req("x", {}));
    // evaluate never touches the sink
    expect(decision.action).toBe("deny");
    // logDecision swallows the sink error
    expect(() => engine.logDecision(decision)).not.toThrow();
  });
});
