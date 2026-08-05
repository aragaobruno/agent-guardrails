# agent-guardrails-server

HTTP API around `@aragao/agent-guardrails`. Same operational shape as the
calculadora de pena: Fastify, `x-api-key` auth, every response carries a
`requestHash` (SHA-256) + `servedAt` timestamp for auditability. Docker-based,
Render-ready.

## Endpoints

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/healthz` | none | Liveness. `{ status, version }`. |
| GET | `/rules` | `x-api-key` | Active rules (id, priority, description), sorted. |
| POST | `/evaluate` | `x-api-key` | Evaluate a tool call. Status reflects the decision. |

**Decision → HTTP status:** `allow` → 200, `quarantine` → 202, `deny` → 403.

## `/evaluate` request

```json
{
  "tool": { "name": "install_npm_package", "riskLevel": "dangerous", "category": "vm" },
  "args": { "package": "lodash; rm -rf /" },
  "inputSource": "heartbeat",
  "turnToolCallCount": 0,
  "spend": { "hourlyByCategory": { "transfer": 0 }, "dailyByCategory": { "transfer": 0 } },
  "turnId": "optional-turn-id"
}
```

`inputSource` is one of `heartbeat | creator | agent | system | wakeup`. Omit or
use `heartbeat` to represent untrusted/external input (authority rules tighten).

## `/evaluate` response

```json
{
  "action": "deny",
  "reasonCode": "SHELL_INJECTION",
  "humanMessage": "...",
  "riskLevel": "dangerous",
  "authorityLevel": "external",
  "toolName": "install_npm_package",
  "argsHash": "…64 hex…",
  "rulesEvaluated": ["…"],
  "rulesTriggered": ["command.shell_injection"],
  "timestamp": "2026-08-05T17:20:00.000Z",
  "requestHash": "…64 hex…",
  "servedAt": "2026-08-05T17:20:00.010Z",
  "version": "0.1.0"
}
```

## Run locally

```bash
# From repo root: build the library first (server depends on it via file:..)
npm ci && npm run build

cd server
npm install
npm run build
GUARDRAILS_API_KEY=your_key node dist/index.js
```

```bash
curl -s localhost:3000/healthz

curl -s -X POST localhost:3000/evaluate \
  -H "content-type: application/json" \
  -H "x-api-key: your_key" \
  -d '{"tool":{"name":"read_docs","riskLevel":"safe","category":"other"},"args":{}}'
```

## Environment

| Var | Required | Default | Notes |
|-----|----------|---------|-------|
| `GUARDRAILS_API_KEY` | yes | — | The key clients send in `x-api-key`. |
| `PORT` | no | 3000 | |
| `GUARDRAILS_DB_PATH` | no | `./guardrails.db` | Audit DB (holds `policy_decisions`, `spend_tracking`). On Render free tier use `/tmp/guardrails.db` (ephemeral). |
| `LOG_LEVEL` | no | info | |

## Deploy to Render

The repo ships a `Dockerfile` (multi-stage: builds the lib, packs it, installs
it hermetically into the server) and a `render.yaml` blueprint.

1. Push the repo to GitLab/GitHub.
2. Render → New → Blueprint → point at the repo. It reads `render.yaml`.
3. Render generates `GUARDRAILS_API_KEY`; copy it from the dashboard.
4. Health check is `/healthz`.

> Note: the free tier's disk is ephemeral, so the audit DB resets on redeploy.
> For durable audit + working rate-limit windows across restarts, attach a
> Render disk and point `GUARDRAILS_DB_PATH` at it, or swap the sink for Postgres.

## Notes on statelessness

Spend is **per-request**: the caller sends the current hourly/daily snapshot in
`spend`, and financial rules read from it. The server does not become the source
of truth for anyone's wallet. Rate-limit rules, by contrast, use the server's own
audit DB (they count recent allowed decisions), so they are only meaningful when
the DB persists across requests.
