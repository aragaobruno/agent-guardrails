# Extraction report

Source: `github.com/Conway-Research/automaton` (shallow clone, extracted 2026-08).
Upstream license: MIT, Copyright (c) 2026 Conway — notice retained in `LICENSE`.
Target: `@aragao/agent-guardrails`.

## Files extracted (logic preserved verbatim unless noted)

| Target | Source | Notes |
|--------|--------|-------|
| `src/policy-engine.ts` | `src/agent/policy-engine.ts` | Constructor + `logDecision` refactored to a `DecisionSink`; evaluation logic unchanged. |
| `src/spend-tracker.ts` | `src/agent/spend-tracker.ts` | Imports remapped only. |
| `src/injection-defense.ts` | `src/agent/injection-defense.ts` | Import path remapped only. |
| `src/policy-rules/*.ts` | `src/agent/policy-rules/*.ts` | 6 rule families + index. Import paths remapped only. |
| `src/self-mod-code.ts` | `src/self-mod/code.ts` | Only `isProtectedFile` + its two constant tables extracted. The self-mod apply/revert machinery was dropped. |
| `src/persistence/sqlite.ts` | `src/state/{schema,database}.ts` | Only `policy_decisions` + `spend_tracking` schema and their insert/query fns. `DecisionSink` abstraction is new. |
| `src/types.ts` | `src/types.ts` | Subset: policy + spend + injection types only. |
| `src/__tests__/*.test.ts` | `src/__tests__/*.test.ts` | 5 suites: financial, authority-rules, spend-tracker, path-protection, injection-defense. |

## Coupling cuts

1. **`ToolContext` → `{ db?: DbCarrier }`.**
   Upstream `ToolContext` carried `identity`, `config`, `db`, `conway`,
   `inference`, `social` — pulling in the entire runtime graph (wallet,
   Conway API client, inference client). Audit showed the policy rules only
   ever read `context.db` (a raw better-sqlite3 handle used by the rate-limit
   family). Reduced to a minimal `{ db?: DbCarrier; rawDb?: Database }` shape.
   *Removed dependency on:* identity/wallet, ConwayClient, InferenceClient,
   SocialClientInterface, AutomatonConfig, AutomatonDatabase.

2. **`PolicyEngine` → depends on `DecisionSink`, not `Database`.**
   Upstream engine held a raw `Database` and called `insertPolicyDecision`
   directly. Introduced `DecisionSink { log(row) }` with `SqliteDecisionSink`
   and `NullDecisionSink`. Constructor still accepts a raw `Database` (duck-typed
   and wrapped) so existing call sites and tests pass unchanged.

3. **`isProtectedFile` isolated from the self-mod runtime.**
   Upstream `self-mod/code.ts` mixed the pure `isProtectedFile` predicate with
   file-mutation apply/revert logic tied to the agent. Only the pure predicate
   and its `PROTECTED_FILES` / `BLOCKED_DIRECTORY_PATTERNS` constants were
   extracted. No runtime, no fs mutation.

4. **Schema slimmed to two tables.**
   Upstream `MIGRATION_V4` created many tables. Only `policy_decisions` and
   `spend_tracking` (+ their indexes) are included, as `GUARDRAILS_SCHEMA`.

5. **Orphan runtime test removed.**
   `authority-rules.test.ts` contained a `promptWithDefault` block importing
   `../setup/prompts.js` — an interactive CLI setup module unrelated to the
   guardrail layer. That single `describe` block (12 lines) was removed. No
   policy assertion was weakened or deleted.

## Lint/strict fixes (no behavior change)

Introduced by enabling `noUnusedLocals` / `noUnusedParameters` on code that
upstream did not build under strict-unused:

- `policy-engine.ts`: removed unused `PolicyRuleResult` import; unused `startTime`
  local replaced by a comment (latency was already recorded as `0` upstream).
- `financial.ts`: `x402_max_single` rule's unused `request` param renamed `_request`
  (rule is declaration-only, returns `null` upstream). Unused `hourlySpend` /
  `dailySpend` reads in the transfer rule converted to `void` calls (retained as
  a declaration of intent, exactly as upstream left them; the rule returns `null`).
- `spend-tracker.ts`: `SpendTrackingRow` type import repointed from the persistence
  module to `types.ts` (its canonical home).

None of these altered any allow/deny/quarantine outcome. All 157 original tests
plus 7 new invariant tests pass.

## Added (not from source)

- `src/index.ts` — public barrel + `createGuardrails()` factory.
- `src/persistence/sqlite.ts` `DecisionSink` / `SqliteDecisionSink` / `NullDecisionSink`.
- `src/__tests__/invariants.test.ts` — I1–I4 verification.
- `package.json`, `tsconfig.json`, `vitest.config.ts`, `.gitignore`, `README.md`.
