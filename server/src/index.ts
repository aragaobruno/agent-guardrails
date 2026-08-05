/**
 * Entrypoint. Reads config from env and starts the server.
 *
 * Env:
 *   GUARDRAILS_API_KEY  (required)  — the x-api-key clients must send.
 *   PORT                (default 3000)
 *   GUARDRAILS_DB_PATH  (default ./guardrails.db)
 */

import { buildApp } from "./app.js";

const apiKey = process.env.GUARDRAILS_API_KEY;
if (!apiKey) {
  console.error("FATAL: GUARDRAILS_API_KEY is not set.");
  process.exit(1);
}

const port = Number(process.env.PORT ?? 3000);
const dbPath = process.env.GUARDRAILS_DB_PATH ?? "./guardrails.db";

const app = buildApp({ apiKey, dbPath });

app
  .listen({ port, host: "0.0.0.0" })
  .then((addr) => app.log.info(`guardrails API listening on ${addr}`))
  .catch((err) => {
    app.log.error(err);
    process.exit(1);
  });
