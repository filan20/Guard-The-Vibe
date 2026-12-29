---
name: cache-cdn-guard
description: Prevent Web Cache Deception, accidental CDN caching of authenticated user responses, shared Redis cache key collisions across tenants and Host/X-Forwarded-Host cache poisoning.
---

# Cache & CDN Isolation Guard

When optimizing slow vibe-coded dashboards on Vercel, Cloudflare, Nginx, or Redis, AI assistants often add aggressive `Cache-Control: public, s-maxage=...` headers or global Redis keys—serving User A's private account data straight to User B.

## When to Activate
- Apps setting `Cache-Control` / `CDN-Cache-Control` headers, using Next.js `revalidate` / `unstable_cache`, Cloudflare/Vercel Edge caching, Nginx `proxy_cache`, or Redis/Upstash caching.

## Mandatory Checks

### 1. Never Cache Authenticated Responses Publicly
Every route returning user-specific or authenticated data MUST explicitly set `Cache-Control: private, no-store`:
- **Vulnerable:**
  ```js
  res.setHeader("Cache-Control", "public, s-maxage=60");
  return res.json(await getAccountProfile(req.user.id));
  ```
- **Secure:** `res.setHeader("Cache-Control", "private, no-store");` (and set `Vary: Authorization, Cookie` whenever responses depend on auth headers/cookies).

### 2. Scope Redis & Application Cache Keys by Tenant/User
- Never key private cached values solely by route path or generic name (`cache.get("dashboard")`); always include the authenticated `tenantId` and `userId` (`dashboard:${tenantId}:${userId}`).
- Invalidate or namespace user caches on logout, role change, or permission revocation.

### 3. Prevent Web Cache Deception & Cache Poisoning
- Reject or normalize unexpected static extensions appended to dynamic paths (e.g. `/api/me/avatar.css`) so CDNs do not cache dynamic JSON as static assets.
- Never reflect unvalidated `X-Forwarded-Host`, `X-Original-URL`, or `X-Host` headers into generated links, canonical URLs, or asset paths stored in shared caches.
- Require authentication (`requirepass` / ACL + TLS) on Redis instances and bind them off the public internet.

## Mapped Scanner Rules
- `GTV-039` (`HIGH`): `Cache-Control` with `public` or `s-maxage` set alongside authenticated `req.user` / `session` / `Authorization` context

## Verification Checklist
- [ ] All authenticated routes send `Cache-Control: private, no-store`
- [ ] Shared Redis/memory cache keys for private data include authenticated `userId`/`tenantId`
- [ ] Unvalidated proxy headers (`X-Forwarded-Host`) are never reflected into cached responses
