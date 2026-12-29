---
name: serverless-edge-guard
description: Secure Vercel Functions, Cloudflare Workers, Supabase Edge Functions and AWS Lambda against warm-instance cross-request state leakage, disabled JWT verification, secrets in wrangler.toml and recursive billing loops.
---

# Serverless & Edge Runtime Guard

Vibe-coded apps deploy heavily to Cloudflare Workers, Supabase Edge Functions, Vercel Serverless/Edge, and AWS Lambda. Warm container reuse and permissive edge configs create subtle cross-user leaks and runaway cloud bills.

## When to Activate
- Repositories containing `wrangler.toml`, `supabase/functions/`, `supabase/config.toml`, `vercel.json`, `serverless.yml`, `template.yaml` (SAM), or AWS Lambda handlers.

## Mandatory Checks

### 1. Prevent Cross-Request Warm-Instance State Leakage
Never store per-request user identity, auth tokens, or mutable user-specific data in top-level/module-scope variables—warm serverless instances reuse module memory across different users:
- **Vulnerable:** `let currentUser = null; export async function handler(req) { currentUser = await auth(req); ... }`
- **Secure:** Keep all user context strictly request-scoped (function parameters or `AsyncLocalStorage`); cache only immutable public config or pooled DB clients at module scope.

### 2. Edge Function Authentication (`verify_jwt` & Lambda URLs)
- In `supabase/config.toml`, flag `verify_jwt = false` on any function that is not an explicitly signed webhook (such as Stripe/Midtrans/Xendit).
- In AWS Lambda / SAM / Terraform, flag `AuthType: NONE` on internal or admin Function URLs unless strong cryptographic auth is verified inside the handler.

### 3. Secrets & Binding Hygiene in `wrangler.toml` / Deploy Configs
- Never place API keys, database passwords, or signing secrets inside plaintext `[vars]` in `wrangler.toml`—use `wrangler secret put` instead.
- Grant each Worker/Lambda the minimum KV, D1, R2, or IAM permissions required.

### 4. Prevent Recursive Invocation & Timeout Billing Bombs
- Guard event-driven triggers (S3/R2 object-created -> writes back to same bucket, webhook self-calls) with loop-prevention markers and explicit execution timeouts + concurrency caps.

## Mapped Scanner Rules
- `GTV-035` (`CRITICAL`): Serverless or Edge function authentication disabled (`verify_jwt = false` or Lambda `AuthType: NONE`)

## Verification Checklist
- [ ] Zero user/session state is stored in module-level globals across serverless handlers
- [ ] Edge functions require JWT or cryptographic webhook signatures; plaintext `[vars]` contain no secrets
- [ ] Event triggers enforce loop guards, concurrency limits, and strict timeouts
