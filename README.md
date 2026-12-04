# @aragao/agent-guardrails

Deterministic, auditable policy layer for LLM agents.

## Live demo

Explore the interactive playground and security dashboard live:
- 🖥️ **Technical Dashboard & Playground**: [https://aragaobruno.github.io/agent-guardrails/](https://aragaobruno.github.io/agent-guardrails/)
- ⚙️ **API Service**: [https://agent-guardrails-api-fs83.onrender.com/healthz](https://agent-guardrails-api-fs83.onrender.com/healthz)

### Dashboard Screenshot
![agent-guardrails Technical Dashboard](docs/screenshots/hero.png)

### Rule Verification Examples
| Evaluation (ALLOW) | Evaluation (DENY) |
| :---: | :---: |
| ![Allow Decision](docs/screenshots/allow.png) | ![Deny Decision](docs/screenshots/deny.png) |

Every tool call an agent wants to make is evaluated against an ordered set of
rules **before** execution. The decision (`allow` / `quarantine` / `deny`) is
computed with zero LLM involvement and is fully auditable: each decision carries
a SHA-256 hash of the tool arguments, a timestamp, and the exact rules that
fired.

Extracted and decoupled from the [Conway/automaton](https://github.com/Conway-Research/automaton)
runtime. All platform coupling (wallet, inference, Conway API, replication) has
been removed — this package is the guardrail core, nothing else.

## Why

An autonomous agent with shell access, a spending capability, and self-modification
is only as safe as the deterministic gate in front of it. A constitution written
into a system prompt is *weighed* by the model, not *enforced*. This package is the
enforcement: pure functions, first-deny-wins, everything logged.

## Invariants

| # | Invariant | Guarantee |
|---|-----------|-----------|
| **I1** | **Determinism** | The same `PolicyRequest` always yields the same `PolicyDecision`. No randomness, no LLM, no clock-dependent branching in the decision path. Verified against 100 repeated runs. |
| **I2** | **Deny-wins & priority order** | Rules evaluate in ascending `priority`. The first `deny` halts evaluation and wins. `quarantine` is retained only if no later `deny` appears. `deny` > `quarantine` > `allow`. |
| **I3** | **Auditability** | Every decision persists a row with a SHA-256 `toolArgsHash`. Raw arguments are never written to the sink — only the hash. |
| **I4** | **Log failure never blocks** | If the decision sink throws, the decision is still returned. Persistence can never gate execution. |

## The six rule families

Evaluated in priority order (lower number = earlier = higher precedence):

| Priority | Family | Rules | Blocks |
|---------:|--------|-------|--------|
| 100 | **validation** | `validate.package_name`, `validate.skill_name`, `validate.git_hash`, `validate.port_range`, `validate.cron_expression`, `validate.address_format` | Malformed inputs before they reach any handler (npm names, skill names, git hashes, ports, cron, 0x addresses). |
| 200 | **path-protection** | `path.protected_files`, `path.read_sensitive`, `path.traversal_detection` | Writes to the agent's own guardrails/identity/config, reads of secrets (`.env`, `wallet.json`), and `../` traversal. |
| 300 | **command-safety** | `command.shell_injection`, `command.forbidden_patterns` | Shell metacharacters and forbidden command patterns in tools interpolated into a shell (`exec`, `pull_upstream`, `install_npm_package`, …). |
| 400 | **authority** | `authority.external_tool_restriction`, `authority.self_mod_from_external` | Dangerous tools and self-modification when the triggering input came from an **external** source (defense against prompt-injection-driven action). |
| 500 | **financial** | `financial.transfer_max_single`, `financial.transfer_hourly_cap`, `financial.transfer_daily_cap`, `financial.minimum_reserve`, `financial.turn_transfer_limit`, `financial.inference_daily_cap`, `financial.require_confirmation`, `financial.x402_max_single`, `financial.x402_domain_allowlist` | Transfer caps (single/hourly/daily), minimum reserve, per-turn transfer count, inference daily budget, x402 per-payment cap and domain allowlist. |
| 600 | **rate-limits** | `rate.genesis_prompt_daily`, `rate.self_mod_hourly`, `rate.spawn_daily` | Frequency abuse: ≤1 genesis-prompt change/day, ≤10 self-mods/hour, ≤3 child spawns/day. Queries the audit table to count recent allows. |

## Install

```bash
npm install @aragao/agent-guardrails better-sqlite3
```

## Usage

### Quick start (with SQLite audit + rate limits)

```typescript
import Database from "better-sqlite3";
import { createGuardrails } from "@aragao/agent-guardrails";
import type { PolicyRequest } from "@aragao/agent-guardrails";

const db = new Database("guardrails.db");

// Schema is created idempotently; SqliteDecisionSink is wired automatically.
const engine = createGuardrails({ db });

const request: PolicyRequest = {
  tool: myTool,                       // { name, riskLevel, category, ... }
  args: { command: "rm -rf /" },
  context: { db: { raw: db } },       // raw handle for rate-limit rules
  turnContext: {
    inputSource: "external",          // came from an untrusted source
    turnToolCallCount: 0,
    sessionSpend: spendTracker,       // SpendTrackerInterface
  },
};

const decision = engine.evaluate(request);
engine.logDecision(decision, currentTurnId);

if (decision.action === "deny") {
  throw new Error(`Blocked: ${decision.reasonCode} — ${decision.humanMessage}`);
}
// proceed to execute the tool
```

### Without persistence (pure evaluation)

```typescript
import { createGuardrails } from "@aragao/agent-guardrails";

// No db, no sink → NullDecisionSink. Rate-limit rules degrade to a safe deny
// (DB_UNAVAILABLE) since they need the audit table.
const engine = createGuardrails();
const decision = engine.evaluate(request);
```

### Custom sink (e.g. Postgres, append-only log)

```typescript
import { PolicyEngine, createDefaultRules } from "@aragao/agent-guardrails";
import type { DecisionSink } from "@aragao/agent-guardrails";

const sink: DecisionSink = { log: (row) => myLogger.append(row) };
const engine = new PolicyEngine(sink, createDefaultRules());
```

### Spend tracking

```typescript
import { SpendTracker, initGuardrailsSchema } from "@aragao/agent-guardrails";

initGuardrailsSchema(db);
const spend = new SpendTracker(db);
spend.recordSpend({ toolName: "transfer", amountCents: 500, category: "transfer" });
const check = spend.checkLimit(500, "transfer", DEFAULT_TREASURY_POLICY);
```

### Prompt-injection sanitization (standalone)

```typescript
import { sanitizeInput } from "@aragao/agent-guardrails";

const result = sanitizeInput(untrustedText, "social_message");
if (result.blocked) {
  // result.threatLevel, result.checks explain why
}
```

## API surface

- `createGuardrails(opts)` — factory returning a ready `PolicyEngine`.
- `PolicyEngine` — `evaluate(request) → PolicyDecision`, `logDecision(decision, turnId?)`.
- `SpendTracker` — DB-backed hourly/daily spend windows + `checkLimit`.
- `sanitizeInput`, `sanitizeToolResult` — injection defense.
- `isProtectedFile(path)` — protected-path predicate.
- Rule factories: `createDefaultRules`, `createValidationRules`, `createCommandSafetyRules`, `createPathProtectionRules`, `createFinancialRules`, `createAuthorityRules`, `createRateLimitRules`.
- Sinks: `SqliteDecisionSink`, `NullDecisionSink`, `DecisionSink` (interface).
- `initGuardrailsSchema(db)`, `GUARDRAILS_SCHEMA`.

## Design notes / decoupling

- `ToolContext` was reduced from the full agent graph to `{ db?: DbCarrier }`. The
  rules only ever read `context.db` as a carrier for a raw better-sqlite3 handle
  (used by the rate-limit family to count recent decisions).
- `PolicyEngine` depends on the `DecisionSink` abstraction, not on a concrete
  database. It still accepts a raw `Database` for backward compatibility (wrapped
  automatically in a `SqliteDecisionSink`).
- Rule logic is unchanged from upstream. Only import boundaries and dead-code
  lint artifacts were touched during extraction.

## Hardening (v0.2.0)

Changes made to prepare this engine as the policy core of LACRE:

| Area | Before | Now |
|------|--------|-----|
| Rule exceptions | A throwing rule crashed `evaluate()` (callers could fail open) | Any rule exception → `deny` with `RULE_ERROR` |
| Input source | Only `undefined`/`heartbeat` were external; unknown values were trusted | Allowlist: only `creator`, `agent`, `system`, `wakeup` are trusted |
| `argsHash` | `sha256(JSON.stringify(args))` — depended on key order | `sha256(canonicalJson(args))` — recursively key-sorted |
| Path rules | Case-sensitive substring/suffix matching | Canonical, case-folded, `/`-separated paths; strips NTFS ADS and trailing dots/spaces; blocks `.env.*` |
| Audit | Log failure silently ignored (I4) | Optional `strictAudit`: `logDecision()` throws `AuditWriteError` ("no evidence, no action") |
| HTTP API | Caller declared `riskLevel`/`category` and its own spend | Server-side tool registry (unregistered → `TOOL_NOT_REGISTERED` deny); spend = `max(server ledger, caller snapshot)`; strict audit on (503 deny); errors return an explicit `deny` body |
| Runtime | `better-sqlite3@11` (no Node 24 build) | `better-sqlite3@12` |

Server env: `GUARDRAILS_TOOL_REGISTRY` (JSON merged over defaults), `GUARDRAILS_ALLOW_UNREGISTERED=1` (evaluate unknown tools as `dangerous`), `GUARDRAILS_STRICT_AUDIT=0` (disable strict audit), `GUARDRAILS_CORS_ORIGIN`.

Known limits: `injection-defense.ts` is a regex heuristic (English patterns) — treat it as a signal, not a defense. Quarantined value transfers are not recorded as spend until a human approves them; the caller must record approved spend.

## Development

```bash
npm run typecheck   # tsc --noEmit, strict
npm run build       # emits dist/
npm test            # vitest run - 197 tests (+21 server)
```

## License

MIT — see `LICENSE` (includes the upstream Conway/automaton copyright notice).
