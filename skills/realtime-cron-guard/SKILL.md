---
name: realtime-cron-guard
description: Secure WebSockets, Socket.IO, Supabase Realtime channels, SSE AI streaming endpoints and scheduled /api/cron or background job routes against unauthorized access, CSWSH and zombie streams.
---

# Realtime, Streaming & Cron Guard

Modern vibe-coded apps rely heavily on WebSockets, Server-Sent Events (SSE) for AI streaming, and HTTP-triggered cron/queue endpoints. AI code frequently leaves cron routes public, WebSocket rooms unauthenticated, and upstream LLM streams running after clients disconnect.

## When to Activate
- Repositories using `socket.io`, `ws`, Supabase Realtime channels, Pusher/Ably, SSE streaming routes, `vercel.json` `crons`, `/api/cron/*`, BullMQ, Inngest, QStash, or Trigger.dev.

## Mandatory Checks

### 1. Protect Scheduled `/api/cron/*` & Background Worker Endpoints
Every HTTP-triggered cron or background job endpoint MUST verify a shared secret or cryptographic signature in constant time:
- **Vulnerable:** `export async function GET() { await runDailyBilling(); return Response.json({ ok: true }); }`
- **Secure:** Verify `Authorization: Bearer ${process.env.CRON_SECRET}` (or provider HMAC signature such as QStash/Inngest) using constant-time comparison and reject unauthorized callers with `401`.

### 2. WebSocket Handshake Auth, Origin & Per-Room Authorization
- Authenticate the user during the WebSocket handshake (verify signed session cookie or short-lived token)—never trust a `userId` sent in the first socket event.
- Restrict WebSocket CORS/origins to an explicit allowlist (prevents **Cross-Site WebSocket Hijacking / CSWSH**):
  - **Vulnerable:** `new Server(httpServer, { cors: { origin: "*" } })`
  - **Secure:** `new Server(httpServer, { cors: { origin: ALLOWED_ORIGINS, credentials: true } })`
- Re-verify authorization on **every `join`/`subscribe` event** so a user cannot join `room:other-user-id` or `order:999`.

### 3. SSE & Zombie AI Stream Cleanup
- Forward `req.signal` / `AbortController` to upstream OpenAI/Anthropic/Gemini streaming requests so disconnecting clients immediately abort token generation (prevents billing drain & connection exhaustion).
- Cap maximum concurrent SSE/WebSocket connections per user and enforce idle timeouts.

## Mapped Scanner Rules
- `GTV-021` (`HIGH`): Cron endpoint handler missing `CRON_SECRET` or authorization header verification
- `GTV-022` (`HIGH`): WebSocket or Socket.IO server configured with wildcard CORS `origin: "*"`

## Verification Checklist
- [ ] All `/api/cron/*` and queue webhook endpoints verify `CRON_SECRET` or provider signatures
- [ ] WebSocket servers restrict `Origin`, authenticate handshakes, and authorize every room/channel subscription
- [ ] Streaming LLM/SSE endpoints propagate `AbortSignal` on client disconnect and cap concurrency
