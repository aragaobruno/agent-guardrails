/**
 * SQLite persistence for the guardrails layer.
 *
 * Provides:
 *   - GUARDRAILS_SCHEMA: the two tables the policy layer needs.
 *   - initGuardrailsSchema(): idempotent schema setup.
 *   - low-level insert/query fns (extracted from automaton's database.ts).
 *   - DecisionSink interface + SqliteDecisionSink implementation, so the
 *     PolicyEngine depends on an abstraction rather than a raw Database.
 *
 * DECOUPLING NOTE: extracted from Conway/automaton src/state/{schema,database}.ts.
 * SQL is unchanged; only the surrounding module boundary is new.
 */

import type Database from "better-sqlite3";
import type { PolicyDecisionRow, SpendTrackingRow } from "../types.js";

/** The subset of the automaton schema (MIGRATION_V4) the guardrails need. */
export const GUARDRAILS_SCHEMA = `
  CREATE TABLE IF NOT EXISTS policy_decisions (
    id TEXT PRIMARY KEY,
    turn_id TEXT,
    tool_name TEXT NOT NULL,
    tool_args_hash TEXT NOT NULL,
    risk_level TEXT NOT NULL CHECK(risk_level IN ('safe','caution','dangerous','forbidden')),
    decision TEXT NOT NULL CHECK(decision IN ('allow','deny','quarantine')),
    rules_evaluated TEXT NOT NULL DEFAULT '[]',
    rules_triggered TEXT NOT NULL DEFAULT '[]',
    reason TEXT NOT NULL DEFAULT '',
    latency_ms INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE INDEX IF NOT EXISTS idx_policy_decisions_turn ON policy_decisions(turn_id);
  CREATE INDEX IF NOT EXISTS idx_policy_decisions_tool ON policy_decisions(tool_name);
  CREATE INDEX IF NOT EXISTS idx_policy_decisions_decision ON policy_decisions(decision);

  CREATE TABLE IF NOT EXISTS spend_tracking (
    id TEXT PRIMARY KEY,
    tool_name TEXT NOT NULL,
    amount_cents INTEGER NOT NULL,
    recipient TEXT,
    domain TEXT,
    category TEXT NOT NULL CHECK(category IN ('transfer','x402','inference','other')),
    window_hour TEXT NOT NULL,
    window_day TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE INDEX IF NOT EXISTS idx_spend_hour ON spend_tracking(category, window_hour);
  CREATE INDEX IF NOT EXISTS idx_spend_day ON spend_tracking(category, window_day);
`;

/** Idempotently create the guardrails tables on the given DB. */
export function initGuardrailsSchema(db: Database.Database): void {
  db.exec(GUARDRAILS_SCHEMA);
}

// ─── policy_decisions ────────────────────────────────────────────

export function insertPolicyDecision(
  db: Database.Database,
  row: PolicyDecisionRow,
): void {
  db.prepare(
    `INSERT INTO policy_decisions (id, turn_id, tool_name, tool_args_hash, risk_level, decision, rules_evaluated, rules_triggered, reason, latency_ms)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    row.id,
    row.turnId,
    row.toolName,
    row.toolArgsHash,
    row.riskLevel,
    row.decision,
    row.rulesEvaluated,
    row.rulesTriggered,
    row.reason,
    row.latencyMs,
  );
}

// ─── spend_tracking ──────────────────────────────────────────────

export function insertSpendRecord(
  db: Database.Database,
  entry: SpendTrackingRow,
): void {
  db.prepare(
    `INSERT INTO spend_tracking (id, tool_name, amount_cents, recipient, domain, category, window_hour, window_day)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    entry.id,
    entry.toolName,
    entry.amountCents,
    entry.recipient,
    entry.domain,
    entry.category,
    entry.windowHour,
    entry.windowDay,
  );
}

export function getSpendByWindow(
  db: Database.Database,
  category: string,
  windowType: "hour" | "day",
  window: string,
): number {
  const column = windowType === "hour" ? "window_hour" : "window_day";
  const row = db
    .prepare(
      `SELECT COALESCE(SUM(amount_cents), 0) as total FROM spend_tracking WHERE category = ? AND ${column} = ?`,
    )
    .get(category, window) as { total: number };
  return row.total;
}

export function pruneSpendRecords(
  db: Database.Database,
  olderThan: string,
): number {
  const result = db
    .prepare("DELETE FROM spend_tracking WHERE created_at < ?")
    .run(olderThan);
  return result.changes;
}

// ─── DecisionSink abstraction ────────────────────────────────────

/**
 * Where policy decisions are persisted. The PolicyEngine depends on this
 * interface, not on better-sqlite3, so alternative backends (Postgres,
 * append-only log, no-op) can be swapped in.
 */
export interface DecisionSink {
  log(row: PolicyDecisionRow): void;
}

/** SQLite-backed decision sink. */
export class SqliteDecisionSink implements DecisionSink {
  private db: Database.Database;

  constructor(db: Database.Database) {
    this.db = db;
  }

  log(row: PolicyDecisionRow): void {
    insertPolicyDecision(this.db, row);
  }
}

/** No-op sink (useful for tests or when audit persistence isn't wanted). */
export class NullDecisionSink implements DecisionSink {
  log(): void {
    /* intentionally empty */
  }
}
