/**
 * Spend tracking for the HTTP API.
 *
 * LACRE hardening: the server is now the source of truth for spend.
 * Previously the caller sent its own hourly/daily spend snapshot, so a
 * compromised agent could report "0 spent" and bypass every cap. Now:
 *
 *   effective spend = max(server-recorded spend, caller snapshot)
 *
 * The caller's snapshot can only make limits STRICTER, never looser.
 * Every allowed financial call is recorded server-side (see app.ts).
 */

import {
  SpendTracker,
  type SpendTrackerInterface,
  type SpendEntry,
  type SpendCategory,
  type TreasuryPolicy,
  type LimitCheckResult,
} from "@aragao/agent-guardrails";
import type Database from "better-sqlite3";
import type { WireSpendSnapshot } from "./types.js";

function snapshotValue(
  map: Partial<Record<string, number>> | undefined,
  category: string,
): number {
  const v = map?.[category];
  return typeof v === "number" && Number.isFinite(v) && v > 0 ? v : 0;
}

export function computeLimit(
  amount: number,
  category: SpendCategory,
  limits: TreasuryPolicy,
  currentHourlySpend: number,
  currentDailySpend: number,
): LimitCheckResult {
  let limitHourly: number;
  let limitDaily: number;

  if (category === "transfer") {
    limitHourly = limits.maxHourlyTransferCents;
    limitDaily = limits.maxDailyTransferCents;
  } else if (category === "x402") {
    limitHourly = limits.maxX402PaymentCents * 10;
    limitDaily = limits.maxX402PaymentCents * 50;
  } else {
    limitHourly = Math.ceil(limits.maxInferenceDailyCents / 6);
    limitDaily = limits.maxInferenceDailyCents;
  }

  if (currentHourlySpend + amount > limitHourly) {
    return {
      allowed: false,
      reason: `Hourly spend cap exceeded: ${currentHourlySpend} + ${amount} > ${limitHourly}`,
      currentHourlySpend,
      currentDailySpend,
      limitHourly,
      limitDaily,
    };
  }
  if (currentDailySpend + amount > limitDaily) {
    return {
      allowed: false,
      reason: `Daily spend cap exceeded: ${currentDailySpend} + ${amount} > ${limitDaily}`,
      currentHourlySpend,
      currentDailySpend,
      limitHourly,
      limitDaily,
    };
  }
  return {
    allowed: true,
    currentHourlySpend,
    currentDailySpend,
    limitHourly,
    limitDaily,
  };
}

export class AuthoritativeSpendTracker implements SpendTrackerInterface {
  private server: SpendTracker;
  private snapshot?: WireSpendSnapshot;

  constructor(db: Database.Database, snapshot?: WireSpendSnapshot) {
    this.server = new SpendTracker(db);
    this.snapshot = snapshot;
  }

  recordSpend(entry: SpendEntry): void {
    this.server.recordSpend(entry);
  }

  getHourlySpend(category: SpendCategory): number {
    return Math.max(
      this.server.getHourlySpend(category),
      snapshotValue(this.snapshot?.hourlyByCategory, category),
    );
  }

  getDailySpend(category: SpendCategory): number {
    return Math.max(
      this.server.getDailySpend(category),
      snapshotValue(this.snapshot?.dailyByCategory, category),
    );
  }

  getTotalSpend(category: SpendCategory, since: Date): number {
    return Math.max(
      this.server.getTotalSpend(category, since),
      snapshotValue(this.snapshot?.dailyByCategory, category),
    );
  }

  checkLimit(
    amount: number,
    category: SpendCategory,
    limits: TreasuryPolicy,
  ): LimitCheckResult {
    return computeLimit(
      amount,
      category,
      limits,
      this.getHourlySpend(category),
      this.getDailySpend(category),
    );
  }

  pruneOldRecords(retentionDays: number): number {
    return this.server.pruneOldRecords(retentionDays);
  }
}

/** Tools whose allowed calls move value, and the spend category they count against. */
export const FINANCIAL_TOOL_CATEGORY: Readonly<Record<string, SpendCategory>> = {
  transfer_credits: "transfer",
  fund_child: "transfer",
  x402_fetch: "x402",
};
