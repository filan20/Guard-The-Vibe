---
name: deploy-hardening-guard
description: Audit production runtime readiness including DEBUG flags, TLS verification, HTTP security headers, Docker non-root and image pinning, internal service bindings and exposed admin/docs routes.
---

# Deployment Hardening Guard

Even clean application code gets compromised when shipped with development defaults, root containers, disabled TLS checks, or exposed debug/admin surfaces.

## When to Activate
- Always active during `vibe-security-audit`.
- Any repository containing `Dockerfile*`, `docker-compose*.yml`, `.env*`, Nginx/Caddy configs, or web framework production settings.

## Mandatory Checks

### 1. Debug Mode, TLS Verification & Error Leakage
- Ensure `DEBUG=False` (Django/Flask/FastAPI), `APP_DEBUG=false` (Laravel), and `NODE_ENV=production` in production configs:
  - **Vulnerable:** `DEBUG=true` or `requests.get(url, verify=False)`
  - **Secure:** Default debug off (`os.getenv("DEBUG", "false").lower() == "true"`) and keep TLS verification enabled.
- Never return raw stack traces, SQL errors, or internal file paths in HTTP 500 responses.

### 2. HTTP Security Headers
Verify the framework middleware or reverse proxy sets:
- `Strict-Transport-Security` (HSTS on HTTPS)
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY` (or CSP `frame-ancestors 'none'`)
- `Referrer-Policy: strict-origin-when-cross-origin`
- `Content-Security-Policy` (prefer nonces/hashes over `'unsafe-inline'` where feasible)

### 3. Docker & Container Hardening
- Pin base image tags (e.g. `python:3.12-slim`, `node:22-alpine`) instead of `:latest`.
- Run containers as a **non-root user** (`USER appuser`) in the final stage.
- Never bake secrets into `ARG` or `ENV` inside a `Dockerfile` (they persist in image layers).
- Ensure `.dockerignore` excludes `.git`, `.env*`, `node_modules`, and local databases.
- Bind internal databases/caches in `docker-compose.yml` to `127.0.0.1:5432:5432` instead of `0.0.0.0`.

### 4. Exposed Admin, Metrics & Docs Routes
- Restrict or authenticate `/admin`, `/metrics`, `/swagger`, `/docs`, `/redoc`, and GraphQL playgrounds in production.

## Mapped Scanner Rules
- `GTV-011` (`HIGH`): Debug mode hardcoded to `true`/`True` (`DEBUG`, `APP_DEBUG`)
- `GTV-012` (`MEDIUM`): TLS certificate verification disabled (`verify=False`, `rejectUnauthorized: false`, `InsecureSkipVerify: true`)
- `GTV-031` (`MEDIUM`): Dockerfile uses `:latest` tag, `USER root`, or embeds secrets in `ENV`/`ARG`

## Verification Checklist
- [ ] Production debug flags are disabled and TLS verification is enforced everywhere
- [ ] Core HTTP security headers are configured in app middleware or reverse proxy
- [ ] Dockerfiles use pinned base images, non-root `USER`, `.dockerignore`, and zero baked-in secrets
