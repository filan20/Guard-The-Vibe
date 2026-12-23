---
name: api-abuse-guard
description: Protect vibe-coded APIs against rate-limit abuse, AI wallet-draining attacks, misconfigured CORS, SSRF and oversized payload DoS.
---

# API Abuse & Wallet-Draining Guard

Vibe-coded apps that expose login routes or paid AI APIs (OpenAI, Anthropic, Gemini, Replicate, Twilio) without throttling can be drained of hundreds of dollars in minutes by automated bots.

## Mandatory Checks

### 1. Rate Limiting & Wallet-Draining Protection
- Verify rate limiting exists on:
  - Auth endpoints (`/login`, `/register`, `/forgot-password`, `/verify-otp`)
  - Paid third-party proxy endpoints (`/api/chat`, `/api/generate`, `/api/sms`, `/api/email`)
  - Public search or form submission endpoints
- For AI/LLM endpoints: enforce **authentication**, **per-user daily/hourly quota**, **max input length** and **explicit `max_tokens` cap** on every provider call.

### 2. CORS Configuration
- Flag `Access-Control-Allow-Origin: *` combined with `Access-Control-Allow-Credentials: true` (or dynamic reflection of arbitrary `Origin` headers).
- Restrict `CORS` origins to an explicit allowlist from environment configuration.

### 3. SSRF (Server-Side Request Forgery)
Whenever backend code fetches a user-supplied URL (link previews, webhooks, image fetchers, PDF generators):
- Allow only `http` and `https` schemes.
- Resolve DNS and block private/internal IP ranges before connecting:
  - `127.0.0.0/8`, `::1/128` (loopback)
  - `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` (RFC1918)
  - `169.254.169.254` / `169.254.0.0/16` (cloud metadata endpoints: AWS/GCP/Azure!)
- Set strict connect/read timeouts (e.g. 5s) and disable or re-validate HTTP redirects.

### 4. Payload & Pagination Limits
- Enforce JSON/body size caps (e.g. `1mb` default) to prevent memory exhaustion.
- Cap list endpoints with a maximum `limit` (e.g. `<= 100`) so clients cannot query `?limit=1000000`.
