/**
 * Guardrails HTTP API (Fastify).
 *
 * POST /evaluate   — evaluate a tool call against the policy engine.
 * GET  /healthz    — liveness.
 * GET  /rules      — list active rule ids + priorities (no secrets).
 *
 * Auth: every non-health route requires the `x-api-key` header to match
 * GUARDRAILS_API_KEY. Auditability mirrors the calculator API: each response
 * carries a requestHash (sha256 of the canonical request body) + servedAt.
 */

import { createHash, timingSafeEqual } from "crypto";
import Fastify, { type FastifyInstance } from "fastify";
import Database from "better-sqlite3";
import {
  PolicyEngine,
  createDefaultRules,
  SqliteDecisionSink,
  initGuardrailsSchema,
  DEFAULT_TREASURY_POLICY,
  type PolicyRequest,
  type ToolContext,
} from "@aragao/agent-guardrails";
import type {
  EvaluateRequestBody,
  EvaluateResponseBody,
} from "./types.js";
import { SnapshotSpendTracker } from "./spend-adapter.js";

const VERSION = "0.1.0";

export interface BuildAppOptions {
  apiKey: string;
  /** SQLite path for the audit DB. ":memory:" for tests. */
  dbPath?: string;
}

function safeEqual(a: string, b: string): boolean {
  const ba = Buffer.from(a);
  const bb = Buffer.from(b);
  if (ba.length !== bb.length) return false;
  return timingSafeEqual(ba, bb);
}

function canonicalHash(body: unknown): string {
  return createHash("sha256").update(JSON.stringify(body)).digest("hex");
}

export function buildApp(opts: BuildAppOptions): FastifyInstance {
  const app = Fastify({ logger: { level: process.env.LOG_LEVEL ?? "info" } });

  const db = new Database(opts.dbPath ?? ":memory:");
  initGuardrailsSchema(db);
  const rules = createDefaultRules(DEFAULT_TREASURY_POLICY);
  const engine = new PolicyEngine(new SqliteDecisionSink(db), rules);

  // CORS & Auth hook.
  app.addHook("onRequest", async (req, reply) => {
    reply.header("Access-Control-Allow-Origin", "*");
    reply.header("Access-Control-Allow-Methods", "GET,POST,OPTIONS,PUT,PATCH,DELETE");
    reply.header("Access-Control-Allow-Headers", "Content-Type,x-api-key");
    if (req.method === "OPTIONS") {
      return reply.code(204).send();
    }
    if (req.url === "/healthz" || req.url === "/") return;
    const provided = req.headers["x-api-key"];
    if (typeof provided !== "string" || !safeEqual(provided, opts.apiKey)) {
      return reply
        .code(401)
        .send({ error: "UNAUTHORIZED", message: "Invalid or missing x-api-key" });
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

  app.post<{ Body: EvaluateRequestBody }>("/evaluate", async (req, reply) => {
    const body = req.body;

    if (!body?.tool?.name || !body.tool.riskLevel || !body.tool.category) {
      return reply.code(400).send({
        error: "BAD_REQUEST",
        message: "tool.name, tool.riskLevel and tool.category are required",
      });
    }

    const context: ToolContext = { db: { raw: db }, rawDb: db };
    const spend = new SnapshotSpendTracker(body.spend);

    const policyRequest: PolicyRequest = {
      tool: {
        name: body.tool.name,
        description: body.tool.description,
        riskLevel: body.tool.riskLevel,
        category: body.tool.category,
      },
      args: body.args ?? {},
      context,
      turnContext: {
        inputSource: body.inputSource,
        turnToolCallCount: body.turnToolCallCount ?? 0,
        sessionSpend: spend,
      },
    };

    const decision = engine.evaluate(policyRequest);
    engine.logDecision(decision, body.turnId);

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
  });

  app.addHook("onClose", async () => {
    db.close();
  });

  return app;
}
