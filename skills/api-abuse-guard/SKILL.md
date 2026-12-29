---
name: api-abuse-guard
description: Protect APIs against missing rate limits, AI wallet-draining attacks, misconfigured CORS, SSRF, DNS rebinding, IP spoofing and oversized payload or GraphQL DoS.
---

# API Abuse & Wallet-Draining Guard

Vibe-coded apps exposing auth endpoints or paid AI/third-party API proxies without throttling can be drained of hundreds of dollars in minutes by automated scripts.

## When to Activate
- Always active during `vibe-security-audit`.
- Any public REST/GraphQL API, login/OTP endpoint, AI/LLM proxy route, or backend URL fetcher.

## Mandatory Checks

### 1. Rate Limiting & AI Wallet-Draining Protection
- Enforce distributed rate limiting (e.g. Redis/Upstash sliding window) on:
  - Auth endpoints (`/login`, `/register`, `/forgot-password`, `/verify-otp`)
  - Paid third-party proxies (`/api/chat`, `/api/generate`, `/api/image`, `/api/sms`)
- For AI/LLM routes: require **authentication**, **per-user daily/hourly token budget**, **max input length**, and an explicit **`max_tokens` cap**.
- Do not trust raw `X-Forwarded-For` headers unless `trust proxy` is configured strictly for your reverse proxy hop count (prevents trivial IP-spoofing rate-limit bypass).

### 2. CORS Configuration
- Flag `Access-Control-Allow-Origin: *` (especially combined with `Access-Control-Allow-Credentials: true`) or blind reflection of the request `Origin` header:
  - **Vulnerable:** `res.setHeader("Access-Control-Allow-Origin", "*")`
  - **Secure:** Match `req.headers.origin` against an explicit `ALLOWED_ORIGINS` allowlist from env config.

### 3. SSRF & Cloud Metadata Protection
Whenever backend code fetches a user-supplied URL (link previews, webhooks, PDF/image fetchers):
- Allow only `http://` and `https://` schemes.
- Resolve DNS and reject loopback (`127.0.0.0/8`, `::1`), RFC1918 private networks (`10/8`, `172.16/12`, `192.168/16`), and cloud metadata IPs (`169.254.169.254`, `metadata.google.internal`).
- Enforce short connect/read timeouts (e.g. `5s`) and re-validate every HTTP redirect target (mitigates redirect & DNS rebinding bypasses).

### 4. Payload, Pagination & GraphQL Limits
- Enforce request body size limits (e.g. `1mb` default).
- Clamp list pagination (`limit = Math.min(Number(req.query.limit) || 20, 100)`).
- For GraphQL APIs, enforce maximum query depth/complexity and disable introspection in production.

## Mapped Scanner Rules
- `GTV-010` (`HIGH`): Permissive CORS wildcard configuration
- `GTV-020` (`CRITICAL`): Cloud metadata endpoint reference or unvalidated SSRF fetch

## Verification Checklist
- [ ] Auth and paid AI proxy routes enforce rate limits, per-user quotas, and `max_tokens`
- [ ] CORS origins are restricted to an explicit environment allowlist
- [ ] Backend URL fetchers validate scheme, resolved IP ranges, redirects, and timeouts
