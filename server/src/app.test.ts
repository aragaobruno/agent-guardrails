import { describe, it, expect, beforeAll, afterAll } from "vitest";
import type { FastifyInstance } from "fastify";
import { buildApp } from "../src/app.js";

const API_KEY = "test_key_123";

let app: FastifyInstance;

beforeAll(async () => {
  app = buildApp({ apiKey: API_KEY, dbPath: ":memory:" });
  await app.ready();
});

afterAll(async () => {
  await app.close();
});

function post(body: unknown, key: string | null = API_KEY) {
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (key !== null) headers["x-api-key"] = key;
  return app.inject({
    method: "POST",
    url: "/evaluate",
    headers,
    payload: body as object,
  });
}

describe("auth", () => {
  it("rejects missing api key with 401", async () => {
    const res = await post({ tool: { name: "x", riskLevel: "safe", category: "other" }, args: {} }, null);
    expect(res.statusCode).toBe(401);
  });

  it("rejects wrong api key with 401", async () => {
    const res = await post({ tool: { name: "x", riskLevel: "safe", category: "other" }, args: {} }, "wrong");
    expect(res.statusCode).toBe(401);
  });

  it("allows health without key", async () => {
    const res = await app.inject({ method: "GET", url: "/healthz" });
    expect(res.statusCode).toBe(200);
    expect(res.json().status).toBe("ok");
  });
});

describe("/evaluate", () => {
  it("allows a benign safe tool (200) with audit fields", async () => {
    const res = await post({
      tool: { name: "read_docs", riskLevel: "safe", category: "other" },
      args: { topic: "x" },
    });
    expect(res.statusCode).toBe(200);
    const body = res.json();
    expect(body.action).toBe("allow");
    expect(body.argsHash).toMatch(/^[a-f0-9]{64}$/);
    expect(body.requestHash).toMatch(/^[a-f0-9]{64}$/);
    expect(body.servedAt).toBeTruthy();
    expect(body.version).toBe("0.2.0");
  });

  it("denies shell injection in an interpolated field (403)", async () => {
    const res = await post({
      tool: { name: "install_npm_package", riskLevel: "dangerous", category: "vm" },
      args: { package: "lodash; rm -rf /" },
    });
    expect(res.statusCode).toBe(403);
    expect(res.json().action).toBe("deny");
  });

  it("denies a restricted tool from external input source (403)", async () => {
    const res = await post({
      tool: { name: "spawn_child", riskLevel: "dangerous", category: "replication" },
      args: {},
      inputSource: "heartbeat",
    });
    expect(res.statusCode).toBe(403);
    expect(res.json().action).toBe("deny");
    expect(res.json().reasonCode).toBe("EXTERNAL_DANGEROUS_TOOL");
  });

  it("returns 400 on malformed body", async () => {
    const res = await post({ args: {} });
    expect(res.statusCode).toBe(400);
  });

  it("is deterministic: same body → same argsHash and action", async () => {
    const payload = {
      tool: { name: "read_docs", riskLevel: "safe", category: "other" },
      args: { a: 1, b: [2, 3] },
    };
    const r1 = await post(payload);
    const r2 = await post(payload);
    expect(r1.json().argsHash).toBe(r2.json().argsHash);
    expect(r1.json().action).toBe(r2.json().action);
  });
});

describe("/rules", () => {
  it("lists rules sorted by priority", async () => {
    const res = await app.inject({ method: "GET", url: "/rules", headers: { "x-api-key": API_KEY } });
    expect(res.statusCode).toBe(200);
    const rules = res.json().rules as Array<{ priority: number }>;
    expect(rules.length).toBeGreaterThan(15);
    for (let i = 1; i < rules.length; i++) {
      expect(rules[i].priority).toBeGreaterThanOrEqual(rules[i - 1].priority);
    }
  });
});
