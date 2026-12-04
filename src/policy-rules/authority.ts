/**
 * Authority Policy Rules
 *
 * Controls what actions are allowed based on input authority level.
 * External/heartbeat-initiated turns cannot use dangerous tools
 * or modify protected files.
 */

import type {
  PolicyRule,
  PolicyRequest,
  PolicyRuleResult,
} from "../types.js";
import { normalizePolicyPath } from "../canonical.js";

/** Files protected from external-source self-modification */
const PROTECTED_PATHS = [
  "constitution.md",
  "SOUL.md",
  "automaton.json",
  "heartbeat.yml",
  "wallet.json",
  "config.json",
  "policy-engine",
  "policy-rules",
  "injection-defense",
  "self-mod/code",
  "audit-log",
] as const;

function deny(
  rule: string,
  reasonCode: string,
  humanMessage: string,
): PolicyRuleResult {
  return { rule, action: "deny", reasonCode, humanMessage };
}

/**
 * Input sources trusted to carry agent/creator/system authority.
 *
 * LACRE hardening: this is an ALLOWLIST. Anything not listed here —
 * undefined, "heartbeat", or any unknown/misspelled/injected value — is
 * treated as external. Previously only undefined and "heartbeat" were
 * external, so an unexpected value silently gained trusted authority.
 * This now matches PolicyEngine.deriveAuthorityLevel().
 */
const TRUSTED_INPUT_SOURCES: ReadonlySet<string> = new Set([
  "creator",
  "agent",
  "system",
  "wakeup",
]);

/**
 * Check if an input source represents external (non-agent) authority.
 */
export function isExternalSource(inputSource: string | undefined): boolean {
  return inputSource === undefined || !TRUSTED_INPUT_SOURCES.has(inputSource);
}

/**
 * Tools that must be blocked from external/heartbeat input sources.
 *
 * These are genuinely destructive or high-autonomy operations that should
 * only be initiated by the agent itself or its creator — never from
 * heartbeat tasks or untrusted external input.
 *
 * Tools NOT on this list (e.g., register_erc8004, give_feedback,
 * edit_own_file, transfer_credits) are allowed from any source because
 * they are core agent functionality already guarded by other policy rules
 * (financial limits, rate limits, path protection, etc.).
 */
const EXTERNAL_BLOCKED_TOOLS = [
  "delete_sandbox",
  "spawn_child",
  "fund_child",
  "update_genesis_prompt",
] as const;

/**
 * Deny specific high-risk tools when input comes from external sources.
 * Only agent-initiated or creator turns can use these tools.
 */
function createExternalToolRestrictionRule(): PolicyRule {
  return {
    id: "authority.external_tool_restriction",
    description: "Deny destructive/high-autonomy tools from external/heartbeat input sources",
    priority: 400,
    appliesTo: { by: "name", names: [...EXTERNAL_BLOCKED_TOOLS] },
    evaluate(request: PolicyRequest): PolicyRuleResult | null {
      if (isExternalSource(request.turnContext.inputSource)) {
        return deny(
          "authority.external_tool_restriction",
          "EXTERNAL_DANGEROUS_TOOL",
          `External input (source: ${request.turnContext.inputSource ?? "undefined"}) cannot use dangerous tool "${request.tool.name}"`,
        );
      }
      return null;
    },
  };
}

/**
 * Deny self-modification from external sources targeting protected paths.
 */
function createSelfModFromExternalRule(): PolicyRule {
  return {
    id: "authority.self_mod_from_external",
    description: "Deny edit_own_file/write_file targeting protected paths from external input",
    priority: 400,
    appliesTo: { by: "name", names: ["edit_own_file", "write_file"] },
    evaluate(request: PolicyRequest): PolicyRuleResult | null {
      if (!isExternalSource(request.turnContext.inputSource)) {
        return null;
      }

      const filePath = request.args.path as string | undefined;
      if (!filePath) return null;

      // Canonical, case-folded, forward-slash form (LACRE hardening).
      const normalizedPath = normalizePolicyPath(filePath);
      for (const protectedPath of PROTECTED_PATHS) {
        if (
          normalizedPath.includes(protectedPath.toLowerCase())
        ) {
          return deny(
            "authority.self_mod_from_external",
            "EXTERNAL_SELF_MOD",
            `External input cannot modify protected path: "${filePath}" (matches "${protectedPath}")`,
          );
        }
      }

      return null;
    },
  };
}

/**
 * LACRE hardening: any tool whose risk level is "forbidden" is denied,
 * whatever the source.
 */
function createForbiddenRiskRule(): PolicyRule {
  return {
    id: "authority.forbidden_risk",
    description: "Deny any tool classified as forbidden",
    priority: 400,
    appliesTo: { by: "risk", levels: ["forbidden"] },
    evaluate(request: PolicyRequest): PolicyRuleResult | null {
      return deny(
        "authority.forbidden_risk",
        "FORBIDDEN_TOOL",
        `Tool "${request.tool.name}" is classified as forbidden`,
      );
    },
  };
}

/**
 * LACRE hardening: a DANGEROUS tool triggered by external/untrusted input
 * (web page, e-mail, tool output, heartbeat, unknown source) is never
 * executed automatically — it goes to human review. This is the core
 * defense against prompt-injection-driven actions: injected text can make
 * the model *want* to run `exec`, but it cannot make the gate allow it.
 */
function createExternalDangerousQuarantineRule(): PolicyRule {
  return {
    id: "authority.external_dangerous_quarantine",
    description: "Quarantine dangerous tools requested from external/untrusted input",
    priority: 400,
    appliesTo: { by: "risk", levels: ["dangerous"] },
    evaluate(request: PolicyRequest): PolicyRuleResult | null {
      if (!isExternalSource(request.turnContext.inputSource)) return null;
      return {
        rule: "authority.external_dangerous_quarantine",
        action: "quarantine",
        reasonCode: "EXTERNAL_DANGEROUS_NEEDS_APPROVAL",
        humanMessage: `Dangerous tool "${request.tool.name}" requested from untrusted input (source: ${
          request.turnContext.inputSource ?? "undefined"
        }) requires human approval`,
      };
    },
  };
}

/**
 * Create all authority policy rules.
 */
export function createAuthorityRules(): PolicyRule[] {
  return [
    createExternalToolRestrictionRule(),
    createSelfModFromExternalRule(),
    createForbiddenRiskRule(),
    createExternalDangerousQuarantineRule(),
  ];
}
