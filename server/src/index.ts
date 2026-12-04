/**
 * Entrypoint. Reads config from env and starts the server.
 *
 * Env:
 *   GUARDRAILS_API_KEY             (required, >= 16 chars) — the x-api-key clients must send.
 *   PORT                           (default 3000)
 *   GUARDRAILS_DB_PATH             (default ./guardrails.db)
 *   GUARDRAILS_TOOL_REGISTRY       (optional) path to a JSON tool registry merged over the defaults
 *   GUARDRAILS_ALLOW_UNREGISTERED  ("1" to evaluate unregistered tools as "dangerous"; default deny)
 *   GUARDRAILS_STRICT_AUDIT        ("0" to disable "no evidence, no action"; default on)
 *   GUARDRAILS_CORS_ORIGIN         (default "*", for the public demo dashboard)
 */

import { buildApp } from "./app.js";
import { loadToolRegistry } from "./tool-registry.js";

const apiKey = process.env.GUARDRAILS_API_KEY;
if (!apiKey || apiKey.trim().length < 16) {
  console.error("FATAL: GUARDRAILS_API_KEY is not set or is shorter than 16 characters.");
  process.exit(1);
}

let toolRegistry;
try {
  toolRegistry = loadToolRegistry(process.env.GUARDRAILS_TOOL_REGISTRY);
} catch (err) {
  console.error(`FATAL: invalid GUARDRAILS_TOOL_REGISTRY: ${(err as Error).message}`);
  process.exit(1);
}

const port = Number(process.env.PORT ?? 3000);
const dbPath = process.env.GUARDRAILS_DB_PATH ?? "./guardrails.db";

const app = buildApp({
  apiKey: apiKey.trim(),
  dbPath,
  toolRegistry,
  allowUnregisteredTools: process.env.GUARDRAILS_ALLOW_UNREGISTERED === "1",
  strictAudit: process.env.GUARDRAILS_STRICT_AUDIT !== "0",
  corsOrigin: process.env.GUARDRAILS_CORS_ORIGIN ?? "*",
});

app
  .listen({ port, host: "0.0.0.0" })
  .then((addr) => app.log.info(`guardrails API listening on ${addr}`))
  .catch((err) => {
    app.log.error(err);
    process.exit(1);
  });
