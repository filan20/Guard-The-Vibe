---
name: auth-idor-guard
description: Audit authorization middleware, BOLA/IDOR ownership checks, BFLA role checks, mass assignment, multi-tenant scoping, Supabase RLS, Firebase Security Rules and JWT verification.
---

# Auth & IDOR Guard

The #1 logic flaw in AI-generated multi-user apps is **Broken Access Control**: routes that authenticate a user (or forget to) but fail to verify object ownership, tenant isolation, or role permissions.

## When to Activate
- Always active during `vibe-security-audit`.
- Any multi-user REST API, GraphQL resolver, tRPC procedure, Next.js Server Action (`"use server"`), Supabase SQL migration, or Firebase `firestore.rules` / `storage.rules`.

## Mandatory Checks

### 1. Missing Auth & Function-Level Authorization (BFLA)
- Every non-public mutation (`POST`, `PUT`, `PATCH`, `DELETE`) and private `GET` must verify the server-side session AND required role/permission (e.g. `admin`, `owner`).
- Never trust `userId`, `orgId`, or `role` sent in the request body or query string.

### 2. IDOR / BOLA & Multi-Tenant Isolation
Scope every single-record lookup and mutation to the authenticated owner or tenant:
- **Vulnerable:** `db.orders.findUnique({ where: { id: req.params.id } })`
- **Secure:** `db.orders.findFirst({ where: { id: req.params.id, userId: session.user.id } })`
- Verify read (`GET`), update (`PATCH`/`PUT`), and delete (`DELETE`) paths—especially in Next.js Server Actions and GraphQL resolvers.

### 3. Mass Assignment Prevention
Never spread raw `req.body` or `await req.json()` into ORM `.create()` or `.update()`:
- **Vulnerable:** `await prisma.user.update({ where: { id }, data: await req.json() })`
- **Secure:** Validate with an explicit schema (`zod`/`pydantic`) picking only editable fields (`name`, `bio`), blocking `role`, `isAdmin`, `plan`, or `credits`.

### 4. Supabase RLS & Firebase Security Rules
- **Supabase:** Verify `ALTER TABLE ... ENABLE ROW LEVEL SECURITY;` on every `public` table, with explicit `SELECT`/`INSERT`/`UPDATE`/`DELETE` policies checking both `USING` and `WITH CHECK` (`auth.uid() = user_id`). Flag `USING (true)` on private tables.
- **Firebase:** Flag `allow read, write: if true;`, separate `allow read: if true;` / `allow write: if true;`, or expired test-mode dates. Enforce `request.auth != null && request.auth.uid == resource.data.userId`.

### 5. JWT & Session Cookie Hardening
- Never allow `alg: "none"`, `verify_signature: False`, or hardcoded fallback secrets (`process.env.JWT_SECRET || "secret"` or `os.getenv("JWT_SECRET", "dev")`).
- Set `HttpOnly`, `Secure` (production), and `SameSite=Lax` (or `Strict`) on session cookies.

## Mapped Scanner Rules
- `GTV-004` (`CRITICAL`): Open Firebase test-mode rule or permissive Supabase `USING (true)` policy
- `GTV-005` (`CRITICAL`): Hardcoded fallback JWT or app secret (`||`, `??`, `os.getenv` default)
- `GTV-014` (`CRITICAL`): Insecure JWT verification (`alg: "none"` or signature verification disabled)

## Verification Checklist
- [ ] Every private route and Server Action verifies session + object ownership (`userId`/`orgId`)
- [ ] All write endpoints allowlist mutable fields via schema validation
- [ ] All Supabase tables have RLS enabled with strict `USING` + `WITH CHECK`, and Firebase rules reject unauthenticated/cross-user access
