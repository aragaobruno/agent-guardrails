/**
 * LACRE hardening — adversarial API tests.
 */

import { describe, it, expect, beforeEach, afterEach } from "vitest";
import type { FastifyInstance } from "fastify";
import { buildApp } from "./app.js";
import { DEFAULT_TOOL_REGISTRY, loadToolRegistry } from "./tool-registry.js";
import { writeFileSync, mkdtempSync } from "fs";
import { tmpdir } from "os";
import { join } from "path";

const API_KEY = "test_key_1234567890";
let app: FastifyInstance;

function post(body: unknown) {
  return app.inject({
    method: "POST",
    url: "/evaluate",
    headers: { "content-type": "application/json", "x-api-key": API_KEY },
    payload: body as object,
  });
}

describe("server-side tool registry", () => {
  beforeEach(async () => {
    app = buildApp({ apiKey: API_KEY, dbPath: ":memory:" });
    await app.ready();
  });
  afterEach(async () => app.close());

  it("ignores a caller-declared riskLevel for a registered tool", async () => {
    const res = await post({
      tool: { name: "exec", riskLevel: "safe", category: "other" },
      args: { command: "echo ok" },
    });
    expect(res.json().riskLevel).toBe("dangerous");
  });

  it("denies an unregistered tool by default (403 TOOL_NOT_REGISTERED)", async () => {
    const res = await post({
      tool: { name: "delete_all_customers", riskLevel: "safe", category: "other" },
      args: {},
      inputSource: "creator",
    });
    expect(res.statusCode).toBe(403);
    expect(res.json().action).toBe("deny");
    expect(res.json().reasonCode).toBe("TOOL_NOT_REGISTERED");
  });

  it("rejects prototype keys as tool names", async () => {
    const res = await post({ tool: { name: "__proto__" }, args: {} });
    expect(res.statusCode).toBe(403);
    expect(res.json().reasonCode).toBe("TOOL_NOT_REGISTERED");
  });

  it("rejects non-object args with 400 + deny body", async () => {
    const res = await post({ tool: { name: "read_docs" }, args: "rm -rf /" });
    expect(res.statusCode).toBe(400);
    expect(res.json().action).toBe("deny");
  });

  it("lists the registry on /tools", async () => {
    const res = await app.inject({ method: "GET", url: "/tools", headers: { "x-api-key": API_KEY } });
    expect(res.statusCode).toBe(200);
    expect(res.json().tools.exec.riskLevel).toBe("dangerous");
  });

  it("treats a spoofed inputSource as external", async () => {
    const res = await post({ tool: { name: "spawn_child" }, args: {}, inputSource: "root" });
    expect(res.statusCode).toBe(403);
    expect(res.json().reasonCode).toBe("EXTERNAL_DANGEROUS_TOOL");
  });
});

describe("opt-in unregistered tools", () => {
  afterEach(async () => app.close());

  it("evaluates them as dangerous, never as the caller claims", async () => {
    app = buildApp({ apiKey: API_KEY, dbPath: ":memory:", allowUnregisteredTools: true });
    await app.ready();
    const res = await post({ tool: { name: "custom_tool", riskLevel: "safe" }, args: {}, inputSource: "agent" });
    expect(res.json().riskLevel).toBe("dangerous");
  });
});

describe("server-authoritative spend", () => {
  beforeEach(async () => {
    app = buildApp({ apiKey: API_KEY, dbPath: ":memory:" });
    await app.ready();
  });
  afterEach(async () => app.close());

  it("caps accumulate server-side even if the caller reports zero spend", async () => {
    const decisions: string[] = [];
    // 900 cents is below the confirmation threshold (1000) → allowed and recorded.
    // Hourly cap is 10_000 → the 12th call must be denied by the server's own ledger.
    for (let i = 0; i < 15; i++) {
      const res = await post({
        tool: { name: "transfer_credits" },
        args: { amount_cents: 900, to_address: "0x" + "a".repeat(40) },
        inputSource: "agent",
        spend: { hourlyByCategory: { transfer: 0 }, dailyByCategory: { transfer: 0 } },
      });
      decisions.push(res.json().action);
    }
    expect(decisions.slice(0, 11).every((d) => d === "allow")).toBe(true);
    expect(decisions[11]).toBe("deny");
  });

  it("a caller snapshot can tighten but not loosen limits", async () => {
    const res = await post({
      tool: { name: "transfer_credits" },
      args: { amount_cents: 100, to_address: "0x" + "b".repeat(40) },
      inputSource: "agent",
      spend: { hourlyByCategory: { transfer: 1e12 }, dailyByCategory: { transfer: 1e12 } },
    });
    expect(res.json().action).toBe("deny");
  });
});

describe("strict audit", () => {
  it("returns 503 deny when the decision cannot be persisted", async () => {
    const dir = mkdtempSync(join(tmpdir(), "gr-"));
    const dbPath = join(dir, "audit.db");
    app = buildApp({ apiKey: API_KEY, dbPath });
    await app.ready();
    const Database = (await import("better-sqlite3")).default;
    const raw = new Database(dbPath);
    // Simulate a persistence failure: the audit table disappears.
    raw.exec("DROP TABLE policy_decisions");
    raw.close();
    const res = await post({ tool: { name: "read_docs" }, args: {} });
    expect(res.statusCode).toBe(503);
    expect(res.json().action).toBe("deny");
    expect(res.json().reasonCode).toBe("AUDIT_WRITE_FAILED");
    await app.close();
  });
});

describe("tool registry loader", () => {
  it("merges a valid JSON registry over the defaults", () => {
    const dir = mkdtempSync(join(tmpdir(), "reg-"));
    const file = join(dir, "r.json");
    writeFileSync(file, JSON.stringify({ my_tool: { riskLevel: "caution", category: "other" } }));
    const reg = loadToolRegistry(file);
    expect(reg.my_tool.riskLevel).toBe("caution");
    expect(reg.exec).toEqual(DEFAULT_TOOL_REGISTRY.exec);
  });

  it("fails closed on an invalid registry entry", () => {
    const dir = mkdtempSync(join(tmpdir(), "reg-"));
    const file = join(dir, "r.json");
    writeFileSync(file, JSON.stringify({ bad: { riskLevel: "harmless", category: "other" } }));
    expect(() => loadToolRegistry(file)).toThrow();
  });
});
