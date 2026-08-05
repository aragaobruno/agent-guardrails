/**
 * Wire-snapshot SpendTracker.
 *
 * The HTTP API is stateless per request for spend: the caller sends the current
 * hourly/daily spend snapshot, and the financial rules read from it. This avoids
 * making the server the source of truth for the caller's wallet while still
 * enforcing caps deterministically.
 */

import type {
  SpendTrackerInterface,
  SpendEntry,
  SpendCategory,
  TreasuryPolicy,
  LimitCheckResult,
} from "@aragao/agent-guardrails";
import type { WireSpendSnapshot } from "./types.js";

export class SnapshotSpendTracker implements SpendTrackerInterface {
  private hourly: Record<string, number>;
  private daily: Record<string, number>;

  constructor(snapshot?: WireSpendSnapshot) {
    this.hourly = {};
    this.daily = {};
    for (const [k, v] of Object.entries(snapshot?.hourlyByCategory ?? {})) {
      if (typeof v === "number") this.hourly[k] = v;
    }
    for (const [k, v] of Object.entries(snapshot?.dailyByCategory ?? {})) {
      if (typeof v === "number") this.daily[k] = v;
    }
  }

  recordSpend(_entry: SpendEntry): void {
    // Stateless per request: recording is a no-op. Callers persist their own
    // spend and send a fresh snapshot next time.
  }

  getHourlySpend(category: SpendCategory): number {
    return this.hourly[category] ?? 0;
  }

  getDailySpend(category: SpendCategory): number {
    return this.daily[category] ?? 0;
  }

  getTotalSpend(category: SpendCategory, _since: Date): number {
    return this.getDailySpend(category);
  }

  checkLimit(
    amount: number,
    category: SpendCategory,
    limits: TreasuryPolicy,
  ): LimitCheckResult {
    const currentHourlySpend = this.getHourlySpend(category);
    const currentDailySpend = this.getDailySpend(category);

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

  pruneOldRecords(_retentionDays: number): number {
    return 0;
  }
}
