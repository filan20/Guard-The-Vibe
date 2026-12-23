---
name: deploy-hardening-guard
description: Audit production deployment readiness including DEBUG flags, HTTP security headers, Docker non-root hardening, exposed admin/docs routes and log PII privacy.
---

# Deployment Hardening Guard

Even clean application code gets compromised when shipped with development defaults, root containers or leaky error pages.

## Mandatory Checks

### 1. Debug Mode & Error Leakage
- Ensure `DEBUG=False` (Django/Flask/FastAPI), `NODE_ENV=production` and `APP_DEBUG=false` (Laravel) in production configs.
- Never return raw stack traces, SQL errors or internal file paths in HTTP 500 responses.

### 2. HTTP Security Headers
Verify the web server, reverse proxy or framework middleware sets:
- `Strict-Transport-Security` (HSTS, when served over HTTPS)
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY` (or CSP `frame-ancestors 'none'`)
- `Referrer-Policy: strict-origin-when-cross-origin`
- `Content-Security-Policy` (restricting script sources where feasible)

### 3. Docker & Container Hygiene
- Run containers as a **non-root user** (`USER appuser`) rather than `root`.
- Never pass secrets via `ARG` or bake them into `ENV` inside a `Dockerfile` (they persist in image layers).
- Pin base image versions (e.g. `python:3.12-slim`, `node:22-alpine`) instead of `:latest`.
- Ensure `.dockerignore` excludes `.git`, `.env`, `node_modules` and local databases.

### 4. Sensitive Endpoints & Log Privacy
- Restrict or authenticate `/admin`, `/metrics`, `/swagger`, `/docs` and GraphQL playgrounds in production if they expose internal data.
- Audit logging statements to confirm passwords, JWTs, API keys, credit card numbers and personal IDs are **never written to logs**.
