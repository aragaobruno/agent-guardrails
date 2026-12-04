/**
 * LACRE hardening tests (adversarial).
 *
 *  H1 - a rule that throws is a deny (fail-closed), never an allow
 *  H2 - unknown / spoofed input sources are treated as external
 *  H3 - strict audit: sink failure surfaces as AuditWriteError
 *  H4 - path rules resist Windows-style bypasses (case, backslash, ADS, trailing dot)
 */

import { describe, it, expect } from "vitest";
import { AuditWriteError } from "../policy-engine.js";
import { createGuardrails } from "../index.js";
import { isExternalSource } from "../policy-rules/authority.js";
import { isSensitiveFile } from "../policy-rules/path-protection.js";
import { isProtectedFile } from "../self-mod-code.js";
import { canonicalJson } from "../canonical.js";
import type {
  PolicyRule,
  PolicyRequest,
  AutomatonTool,
  ToolContext,
  SpendTrackerInterface,
  InputSource,
} from "../types.js";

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
    riskLevel: "dangerous",
    category: "other",
  };
}

function req(
  toolName: string,
  args: Record<string, unknown>,
  inputSource: string | undefined = "agent",
): PolicyRequest {
  return {
    tool: tool(toolName),
    args,
    context: {} as ToolContext,
    turnContext: {
      inputSource: inputSource as InputSource | undefined,
      turnToolCallCount: 0,
      sessionSpend: mockSpend(),
    },
  };
}

const throwingRule: PolicyRule = {
  id: "test.throws",
  description: "always throws",
  priority: 1,
  appliesTo: { by: "all" },
  evaluate(): never {
    throw new Error("boom");
  },
};

describe("H1 — fail-closed on rule exceptions", () => {
  it("a throwing rule yields deny RULE_ERROR (not an exception, not allow)", () => {
    const engine = createGuardrails({ rules: [throwingRule] });
    const d = engine.evaluate(req("anything", {}));
    expect(d.action).toBe("deny");
    expect(d.reasonCode).toBe("RULE_ERROR");
    expect(d.rulesTriggered).toContain("test.throws");
  });

  it("a throwing rule beats an earlier quarantine", () => {
    const quarantine: PolicyRule = {
      id: "test.q",
      description: "q",
      priority: 0,
      appliesTo: { by: "all" },
      evaluate: () => ({ rule: "test.q", action: "quarantine", reasonCode: "Q", humanMessage: "q" }),
    };
    const engine = createGuardrails({ rules: [quarantine, throwingRule] });
    expect(engine.evaluate(req("x", {})).action).toBe("deny");
  });
});

describe("H2 — input-source allowlist", () => {
  it.each([undefined, "heartbeat", "AGENT", "admin", "root", "agent ", "", "system\u200b"])(
    "treats %j as external",
    (src) => {
      expect(isExternalSource(src as string | undefined)).toBe(true);
    },
  );

  it.each(["creator", "agent", "system", "wakeup"])("treats %s as trusted", (src) => {
    expect(isExternalSource(src)).toBe(false);
  });

  it("a spoofed source cannot use an external-blocked tool", () => {
    const engine = createGuardrails();
    const d = engine.evaluate(req("spawn_child", {}, "superuser"));
    expect(d.action).toBe("deny");
    expect(d.reasonCode).toBe("EXTERNAL_DANGEROUS_TOOL");
  });
});

describe("H3 — strict audit (no evidence, no action)", () => {
  const failingSink = {
    log() {
      throw new Error("disk full");
    },
  };

  it("default mode keeps invariant I4 (no throw)", () => {
    const engine = createGuardrails({ rules: [], sink: failingSink });
    const d = engine.evaluate(req("x", {}));
    expect(() => engine.logDecision(d)).not.toThrow();
  });

  it("strict mode throws AuditWriteError", () => {
    const engine = createGuardrails({ rules: [], sink: failingSink, strictAudit: true });
    const d = engine.evaluate(req("x", {}));
    expect(() => engine.logDecision(d)).toThrow(AuditWriteError);
  });
});

describe("H4 — path normalization bypasses", () => {
  it.each([
    "C:\\app\\WALLET.JSON",
    "./Wallet.json",
    "wallet.json.",
    "wallet.json::$DATA",
    "/home/agent/.ENV",
    "config/.env.production",
    "keys\\server.PEM",
  ])("sensitive read blocked: %s", (p) => {
    expect(isSensitiveFile(p)).toBe(true);
  });

  it.each([
    "C:\\agent\\SOUL.MD",
    "agent\\policy-engine.ts".replace("policy-engine", "agent/policy-engine"),
    "/home/u/.SSH/authorized_keys",
    "/etc/passwd",
    "Constitution.md ",
  ])("protected write blocked: %s", (p) => {
    expect(isProtectedFile(p)).toBe(true);
  });

  it("ordinary files are not flagged", () => {
    expect(isSensitiveFile("notes/readme.md")).toBe(false);
    expect(isProtectedFile("src/app.py")).toBe(false);
  });

  it("external self-mod via case/backslash tricks is denied", () => {
    const engine = createGuardrails();
    const d = engine.evaluate(req("write_file", { path: "C:\\bot\\Policy-Rules\\x.ts" }, "heartbeat"));
    expect(d.action).toBe("deny");
  });
});

describe("canonicalJson", () => {
  it("sorts keys recursively and drops undefined", () => {
    expect(canonicalJson({ b: 1, a: { d: undefined, c: [3, { z: 1, y: 2 }] } })).toBe(
      '{"a":{"c":[3,{"y":2,"z":1}]},"b":1}',
    );
  });
});

describe("H5 — injection-driven dangerous actions", () => {
  function dangerousReq(src: string | undefined, risk: "dangerous" | "forbidden" = "dangerous") {
    const r = req("exec", { command: "cat notes.txt" });
    r.tool = { ...r.tool, riskLevel: risk };
    // Set explicitly: a default parameter would turn `undefined` into "agent".
    r.turnContext = { ...r.turnContext, inputSource: src as InputSource | undefined };
    return r;
  }

  it.each([undefined, "heartbeat", "web_page"])(
    "dangerous tool from untrusted source %j is quarantined for human approval",
    (src) => {
      const d = createGuardrails().evaluate(dangerousReq(src));
      expect(d.action).toBe("quarantine");
      expect(d.reasonCode).toBe("EXTERNAL_DANGEROUS_NEEDS_APPROVAL");
    },
  );

  it("the same tool from the agent itself is not quarantined by this rule", () => {
    const d = createGuardrails().evaluate(dangerousReq("agent"));
    expect(d.rulesTriggered).not.toContain("authority.external_dangerous_quarantine");
  });

  it("a forbidden tool is denied even for trusted sources", () => {
    const d = createGuardrails().evaluate(dangerousReq("creator", "forbidden"));
    expect(d.action).toBe("deny");
    expect(d.reasonCode).toBe("FORBIDDEN_TOOL");
  });
});
