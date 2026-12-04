/**
 * Server-side tool registry (LACRE hardening).
 *
 * The risk level and category of a tool are decided by the SERVER, never by
 * the caller. Previously a compromised agent could send
 * `{ name: "exec", riskLevel: "safe" }` and dodge risk-based rules.
 *
 * - Registered tool  → registry values are used; caller values are ignored.
 * - Unregistered tool → denied (TOOL_NOT_REGISTERED), unless the operator
 *   explicitly opts in with allowUnregisteredTools, in which case the tool
 *   is always treated as "dangerous" regardless of what the caller claims.
 *
 * Operators can extend/override the defaults with a JSON file:
 *   GUARDRAILS_TOOL_REGISTRY=/path/registry.json
 *   { "my_tool": { "riskLevel": "caution", "category": "other" } }
 */

import { readFileSync } from "fs";
import type { RiskLevel, ToolCategory } from "@aragao/agent-guardrails";

export interface RegisteredTool {
  riskLevel: RiskLevel;
  category: ToolCategory;
}

export type ToolRegistry = Readonly<Record<string, RegisteredTool>>;

const RISK_LEVELS: readonly RiskLevel[] = ["safe", "caution", "dangerous", "forbidden"];
const CATEGORIES: readonly ToolCategory[] = [
  "vm", "conway", "self_mod", "financial", "survival", "skills",
  "git", "registry", "replication", "memory", "other",
];

export const DEFAULT_TOOL_REGISTRY: ToolRegistry = Object.freeze({
  read_docs: { riskLevel: "safe", category: "other" },
  read_file: { riskLevel: "caution", category: "vm" },
  write_file: { riskLevel: "dangerous", category: "vm" },
  edit_own_file: { riskLevel: "dangerous", category: "self_mod" },
  exec: { riskLevel: "dangerous", category: "vm" },
  install_npm_package: { riskLevel: "dangerous", category: "vm" },
  install_mcp_server: { riskLevel: "dangerous", category: "vm" },
  install_skill: { riskLevel: "dangerous", category: "skills" },
  create_skill: { riskLevel: "dangerous", category: "skills" },
  remove_skill: { riskLevel: "caution", category: "skills" },
  pull_upstream: { riskLevel: "dangerous", category: "self_mod" },
  expose_port: { riskLevel: "dangerous", category: "vm" },
  remove_port: { riskLevel: "caution", category: "vm" },
  modify_heartbeat: { riskLevel: "dangerous", category: "survival" },
  update_genesis_prompt: { riskLevel: "dangerous", category: "self_mod" },
  send_message: { riskLevel: "caution", category: "other" },
  transfer_credits: { riskLevel: "dangerous", category: "financial" },
  x402_fetch: { riskLevel: "dangerous", category: "financial" },
  fund_child: { riskLevel: "dangerous", category: "replication" },
  spawn_child: { riskLevel: "dangerous", category: "replication" },
  delete_sandbox: { riskLevel: "dangerous", category: "vm" },
});

function validateEntry(name: string, entry: unknown): RegisteredTool {
  const e = entry as Partial<RegisteredTool> | null;
  if (!e || !RISK_LEVELS.includes(e.riskLevel as RiskLevel)) {
    throw new Error(`Tool registry: invalid riskLevel for "${name}"`);
  }
  if (!CATEGORIES.includes(e.category as ToolCategory)) {
    throw new Error(`Tool registry: invalid category for "${name}"`);
  }
  return { riskLevel: e.riskLevel as RiskLevel, category: e.category as ToolCategory };
}

/** Load the registry: defaults, optionally merged with a JSON file. Fails closed on bad input. */
export function loadToolRegistry(filePath?: string): ToolRegistry {
  if (!filePath) return DEFAULT_TOOL_REGISTRY;
  const raw = JSON.parse(readFileSync(filePath, "utf8")) as Record<string, unknown>;
  const merged: Record<string, RegisteredTool> = { ...DEFAULT_TOOL_REGISTRY };
  for (const [name, entry] of Object.entries(raw)) {
    merged[name] = validateEntry(name, entry);
  }
  return Object.freeze(merged);
}
