---
name: auth-idor-guard
description: Audit authentication middleware, Broken Access Control, IDOR, mass assignment, Supabase RLS, Firebase Security Rules and JWT/session hardening.
---

# Auth & IDOR Guard

The #1 logic flaw in AI-generated multi-user apps is **Broken Access Control**: routes that authenticate a user (or forget to!) but fail to verify whether that user owns the requested record.

## Mandatory Checks

### 1. Missing Authentication on Endpoints & Server Actions
- Inspect every REST route, GraphQL resolver, tRPC procedure and Next.js Server Action (`"use server"`).
- Verify that every non-public mutation (`POST`, `PUT`, `PATCH`, `DELETE`) and private `GET` explicitly verifies the authenticated session **on the server** (never trust a `userId` sent in the request body or query string!).

### 2. IDOR (Insecure Direct Object Reference)
For every query using an ID from URL params or body (e.g. `/api/invoices/[id]`, `/orders/:id`):
- **Vulnerable:** `db.orders.findUnique({ where: { id } })`
- **Secure:** `db.orders.findFirst({ where: { id, userId: session.user.id } })`
- Check both read (`GET`) AND write (`PATCH`, `DELETE`) paths.

### 3. Mass Assignment & Privilege Escalation
- Never pass raw `req.body` or `await req.json()` directly into ORM `.create()` or `.update()`.
- Explicitly allowlist editable fields so attackers cannot inject `role: "admin"`, `is_staff: true`, `plan: "enterprise"` or `credits: 999999`.

### 4. Supabase RLS & Firebase Security Rules
- **Supabase:** Verify Row Level Security (`ALTER TABLE ... ENABLE ROW LEVEL SECURITY;`) is enabled on EVERY table in the `public` schema, with explicit `SELECT`/`INSERT`/`UPDATE`/`DELETE` policies checking `auth.uid() = user_id`. Flag any `USING (true)` policy on private tables.
- **Firebase:** Flag `allow read, write: if true;` or expired test-mode dates in `firestore.rules` / `storage.rules`. Require `request.auth != null && request.auth.uid == resource.data.userId`.

### 5. Sessions, Cookies & Passwords
- Session/JWT cookies must set `HttpOnly`, `Secure` (in production) and `SameSite=Lax` (or `Strict`).
- Never store long-lived auth tokens in `localStorage` if avoidable.
- Passwords must be hashed with `argon2`, `scrypt` or `bcrypt` (never MD5, SHA-1, plain SHA-256 or plaintext).
- Never accept JWT `alg: "none"` or hardcoded fallback secrets (`process.env.JWT_SECRET || "secret"`).
