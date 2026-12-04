/**
 * Guardrails HTTP API (Fastify).
 *
 * POST /evaluate   — evaluate a tool call against the policy engine.
 * GET  /healthz    — liveness.
 * GET  /rules      — list active rule ids + priorities (no secrets).
 * GET  /tools      — list the server-side tool registry.
 *
 * Auth: every non-health route requires the `x-api-key` header to match
 * GUARDRAILS_API_KEY. Each response carries a requestHash (sha256 of the
 * canonical request body) + servedAt.
 *
 * LACRE hardening:
 *   - Tool risk/category come from the server registry, not the caller.
 *   - Unregistered tools are denied (TOOL_NOT_REGISTERED) by default.
 *   - Spend is tracked server-side; the caller snapshot can only tighten caps.
 *   - Strict audit: if the decision cannot be persisted → 503 deny.
 *   - Any unexpected error → 500 with an explicit `action: "deny"` body.
 */

import { createHash, timingSafeEqual } from "crypto";
import Fastify, { type FastifyError, type FastifyInstance } from "fastify";
import Database from "better-sqlite3";
import {
  PolicyEngine,
  AuditWriteError,
  createDefaultRules,
  SqliteDecisionSink,
  initGuardrailsSchema,
  canonicalJson,
  DEFAULT_TREASURY_POLICY,
  type PolicyRequest,
  type PolicyDecision,
  type ToolContext,
} from "@aragao/agent-guardrails";
import type {
  EvaluateRequestBody,
  EvaluateResponseBody,
} from "./types.js";
import {
  AuthoritativeSpendTracker,
  FINANCIAL_TOOL_CATEGORY,
} from "./spend-adapter.js";
import {
  DEFAULT_TOOL_REGISTRY,
  type ToolRegistry,
} from "./tool-registry.js";

const VERSION = "0.2.0";

export interface BuildAppOptions {
  apiKey: string;
  /** SQLite path for the audit DB. ":memory:" for tests. */
  dbPath?: string;
  /** Server-side tool registry. Defaults to DEFAULT_TOOL_REGISTRY. */
  toolRegistry?: ToolRegistry;
  /** Opt-in: evaluate unregistered tools (always as "dangerous"). Default false. */
  allowUnregisteredTools?: boolean;
  /** "No evidence, no action". Default true. */
  strictAudit?: boolean;
  /** Value for Access-Control-Allow-Origin. Default "*" (demo dashboard). */
  corsOrigin?: string;
}

function safeEqual(a: string, b: string): boolean {
  const ba = Buffer.from(a);
  const bb = Buffer.from(b);
  if (ba.length !== bb.length) return false;
  return timingSafeEqual(ba, bb);
}

function canonicalHash(body: unknown): string {
  return createHash("sha256").update(canonicalJson(body ?? null)).digest("hex");
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

export function buildApp(opts: BuildAppOptions): FastifyInstance {
  const app = Fastify({
    logger: { level: process.env.LOG_LEVEL ?? "info" },
    bodyLimit: 256 * 1024,
  });

  const registry = opts.toolRegistry ?? DEFAULT_TOOL_REGISTRY;
  const strictAudit = opts.strictAudit !== false;
  const corsOrigin = opts.corsOrigin ?? "*";

  const db = new Database(opts.dbPath ?? ":memory:");
  initGuardrailsSchema(db);
  const rules = createDefaultRules(DEFAULT_TREASURY_POLICY);
  const engine = new PolicyEngine(new SqliteDecisionSink(db), rules, { strictAudit });

  // Fail-closed error handler: never let an error look like an allow.
  app.setErrorHandler((rawErr, _req, reply) => {
    const err = rawErr as FastifyError;
    const statusCode =
      typeof err?.statusCode === "number" && err.statusCode >= 400 && err.statusCode < 500
        ? err.statusCode
        : 500;
    if (statusCode >= 500) app.log.error(err);
    return reply.code(statusCode).send({
      action: "deny",
      error: statusCode >= 500 ? "INTERNAL_ERROR" : "BAD_REQUEST",
      reasonCode: statusCode >= 500 ? "EVALUATION_ERROR" : "BAD_REQUEST",
      message:
        statusCode >= 500
          ? "Evaluation failed; denied fail-closed"
          : err.message,
    });
  });

  // CORS & Auth hook.
  app.addHook("onRequest", async (req, reply) => {
    reply.header("Access-Control-Allow-Origin", corsOrigin);
    reply.header("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
    reply.header("Access-Control-Allow-Headers", "Content-Type,x-api-key");
    if (req.method === "OPTIONS") {
      return reply.code(204).send();
    }
    if (req.url === "/healthz" || req.url === "/") return;
    const provided = req.headers["x-api-key"];
    if (typeof provided !== "string" || !safeEqual(provided, opts.apiKey)) {
      return reply
        .code(401)
        .send({ action: "deny", error: "UNAUTHORIZED", message: "Invalid or missing x-api-key" });
    }
  });

  app.get("/healthz", async () => ({ status: "ok", version: VERSION }));

  app.get("/rules", async () => ({
    version: VERSION,
    rules: rules
      .slice()
      .sort((a, b) => a.priority - b.priority)
      .map((r) => ({ id: r.id, priority: r.priority, description: r.description })),
  }));

  app.get("/tools", async () => ({
    version: VERSION,
    allowUnregisteredTools: opts.allowUnregisteredTools === true,
    tools: registry,
  }));

  function respond(
    reply: import("fastify").FastifyReply,
    body: EvaluateRequestBody,
    decision: PolicyDecision,
  ) {
    const response: EvaluateResponseBody = {
      action: decision.action,
      reasonCode: decision.reasonCode,
      humanMessage: decision.humanMessage,
      riskLevel: decision.riskLevel,
      authorityLevel: decision.authorityLevel,
      toolName: decision.toolName,
      argsHash: decision.argsHash,
      rulesEvaluated: decision.rulesEvaluated,
      rulesTriggered: decision.rulesTriggered,
      timestamp: decision.timestamp,
      requestHash: canonicalHash(body),
      servedAt: new Date().toISOString(),
      version: VERSION,
    };
    // HTTP status reflects the decision: deny → 403, quarantine → 202, allow → 200.
    const status =
      decision.action === "deny" ? 403 : decision.action === "quarantine" ? 202 : 200;
    return reply.code(status).send(response);
  }

  app.post<{ Body: EvaluateRequestBody }>("/evaluate", async (req, reply) => {
    const body = req.body;

    if (
      !isPlainObject(body) ||
      !isPlainObject(body.tool) ||
      typeof body.tool.name !== "string" ||
      body.tool.name.length === 0 ||
      (body.args !== undefined && !isPlainObject(body.args))
    ) {
      return reply.code(400).send({
        action: "deny",
        error: "BAD_REQUEST",
        message: "tool.name (string) is required; args must be an object",
      });
    }

    const toolName = body.tool.name;
    const registered = Object.prototype.hasOwnProperty.call(registry, toolName)
      ? registry[toolName]
      : undefined;

    const args = body.args ?? {};
    const spend = new AuthoritativeSpendTracker(db, body.spend);
    const context: ToolContext = { db: { raw: db }, rawDb: db };

    // Unregistered tool → deny (fail-closed), unless the operator opted in.
    if (!registered && opts.allowUnregisteredTools !== true) {
      const decision: PolicyDecision = {
        action: "deny",
        reasonCode: "TOOL_NOT_REGISTERED",
        humanMessage: `Tool "${toolName}" is not in the server tool registry`,
        riskLevel: "forbidden",
        authorityLevel: PolicyEngine.deriveAuthorityLevel(body.inputSource),
        toolName,
        argsHash: createHash("sha256").update(canonicalJson(args)).digest("hex"),
        rulesEvaluated: ["server.tool_registry"],
        rulesTriggered: ["server.tool_registry"],
        timestamp: new Date().toISOString(),
      };
      try {
        engine.logDecision(decision, body.turnId);
      } catch (err) {
        if (err instanceof AuditWriteError) {
          return reply.code(503).send({ action: "deny", reasonCode: "AUDIT_WRITE_FAILED", message: err.message });
        }
        throw err;
      }
      return respond(reply, body, decision);
    }

    const policyRequest: PolicyRequest = {
      tool: {
        name: toolName,
        description: body.tool.description,
        // Registry is authoritative; unregistered (opt-in) tools are always "dangerous".
        riskLevel: registered ? registered.riskLevel : "dangerous",
        category: registered ? registered.category : "other",
      },
      args,
      context,
      turnContext: {
        inputSource: body.inputSource,
        turnToolCallCount:
          typeof body.turnToolCallCount === "number" && body.turnToolCallCount >= 0
            ? body.turnToolCallCount
            : 0,
        sessionSpend: spend,
      },
    };

    const decision = engine.evaluate(policyRequest);

    try {
      engine.logDecision(decision, body.turnId);
    } catch (err) {
      if (err instanceof AuditWriteError) {
        return reply.code(503).send({ action: "deny", reasonCode: "AUDIT_WRITE_FAILED", message: err.message });
      }
      throw err;
    }

    // Record allowed value-moving calls server-side so caps hold across requests.
    const spendCategory = FINANCIAL_TOOL_CATEGORY[toolName];
    const amount = args.amount_cents;
    if (
      decision.action === "allow" &&
      spendCategory &&
      typeof amount === "number" &&
      Number.isFinite(amount) &&
      amount > 0
    ) {
      spend.recordSpend({
        toolName,
        amountCents: amount,
        category: spendCategory,
        recipient: typeof args.to_address === "string" ? args.to_address : undefined,
        domain: typeof args.url === "string" ? args.url : undefined,
      });
    }

    return respond(reply, body, decision);
  });

  app.addHook("onClose", async () => {
    db.close();
  });

  return app;
}
