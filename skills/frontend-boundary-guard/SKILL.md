---
name: frontend-boundary-guard
description: Audit client/server boundaries in Next.js, Nuxt, SvelteKit and React/Vite apps against RSC prop over-serialization, middleware-only auth bypass, client paywall gating, unsafe postMessage listeners and exposed source maps.
---

# Frontend Boundary & SSR/RSC Guard

Modern full-stack frameworks blend server and client code in the same repository. AI assistants routinely leak private server fields into browser payloads, rely solely on edge middleware for auth, or leave `postMessage` handlers open to arbitrary origins.

## When to Activate
- Repositories using Next.js (App Router / Pages Router), Nuxt, SvelteKit, Astro, React, or Vite (`next.config.*`, `vite.config.*`, `"use client"`, `window.postMessage`).

## Mandatory Checks

### 1. RSC / SSR Prop Over-Serialization
Never pass raw ORM/database user records from a Server Component or loader (`getServerSideProps`, `+page.server.ts`) directly into a Client Component—every serialized prop is visible in the browser HTML/RSC flight payload:
- **Vulnerable:** `<ProfileClient user={await prisma.user.findUnique({ where: { id } })} />`
- **Secure:** Project a minimal safe DTO (`{ id, name, avatarUrl }`) or use React `taintObjectReference` / `server-only` imports to prevent accidental leakage.

### 2. Defense-in-Depth Auth (Never Middleware-Only)
- Never rely exclusively on Next.js `middleware.ts` (or edge routing guards) as the sole authentication check—middleware bypasses and internal subrequest flaws can skip it.
- Always re-verify the session and ownership inside your **Data Access Layer (DAL)**, API route handlers, and every `"use server"` Server Action.

### 3. Server-Side Feature & Paywall Enforcement
- Treat client checks (`if (user.plan === "pro")`) strictly as UI convenience; enforce plan entitlements and usage limits on the backend endpoint performing the action.

### 4. Safe `postMessage` Origin Validation
Every `window.addEventListener("message", ...)` handler MUST validate `event.origin` against an exact allowlist before reading `event.data`:
- **Vulnerable:** `window.addEventListener("message", (e) => setToken(e.data.token));`
- **Secure:** `window.addEventListener("message", (e) => { if (e.origin !== ALLOWED_ORIGIN) return; ... });`

### 5. Production Source Maps
- Keep `productionBrowserSourceMaps: false` (Next.js) and avoid shipping public `.map` files in production bundles unless intentionally uploaded privately to an error tracker.

## Mapped Scanner Rules
- `GTV-017` (`HIGH`): `window.addEventListener("message", ...)` listener missing explicit `event.origin` validation
- `GTV-018` (`MEDIUM`): Production browser source maps explicitly enabled in framework build config

## Verification Checklist
- [ ] Server Components and SSR loaders pass only explicit minimal DTOs to client components
- [ ] Auth and plan checks are enforced inside the Data Access Layer and Server Actions, not only middleware
- [ ] All `postMessage` listeners verify exact `event.origin` and production builds do not expose public `.map` files
