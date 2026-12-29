---
name: oauth-otp-guard
description: Harden authentication lifecycles including OAuth2 state/PKCE, account pre-hijacking prevention, OTP and magic-link rate/expiry controls, open callback redirects, user enumeration and session revocation.
---

# OAuth, OTP & Account Takeover Guard

While `auth-idor-guard` protects authorization after login, `oauth-otp-guard` protects the **authentication and account-recovery lifecycle**, where vibe-coded flows frequently allow account takeover.

## When to Activate
- Repositories implementing OAuth2/OIDC (NextAuth/Auth.js, Clerk, Supabase Auth, Passport, Django Allauth, Laravel Socialite), magic links, email/SMS OTP verification, or password reset flows.

## Mandatory Checks

### 1. OAuth2 State, PKCE & Callback Allowlisting
- Ensure OAuth flows enforce cryptographically random `state` (prevents Login CSRF) and PKCE (`S256`) where supported.
- Never trust raw `callbackUrl`, `redirect_uri`, or `returnTo` query parameters:
  - **Vulnerable:** `const next = req.query.callbackUrl; res.redirect(next);`
  - **Secure:** Allow only relative paths starting with a single `/` (rejecting `//evil.com`) or exact hosts from an allowlist.

### 2. Prevent OAuth Account Pre-Hijacking
- Disable blind automatic linking between an OAuth provider and an existing unverified email/password account:
  - **Vulnerable:** `allowDangerousEmailAccountLinking: true` (Auth.js / NextAuth)
  - **Secure:** Require verified email ownership on both sides or explicit re-authentication before linking providers.
- Avoid leaving `AUTH_TRUST_HOST=true` blindly enabled in untrusted proxy environments without verifying reverse-proxy `Host` headers.

### 3. OTP & Magic-Link Hardening
- Generate OTPs and magic-link tokens using CSPRNG (`crypto.randomInt` / `crypto.randomBytes`, never `Math.random()`).
- Enforce short TTL (5–10 minutes), strict maximum verification attempts (e.g. 3–5 attempts before invalidation), and **single-use invalidation** immediately on success.
- Store only hashed reset/magic-link tokens (`SHA-256`) in the database so a read-only DB leak cannot hijack active links.

### 4. Enumeration & Session Lifecycle
- Return uniform error messages and timing on `/login` and `/forgot-password` to prevent email/account enumeration.
- Rotate session IDs on login/privilege change, and **revoke all active sessions/refresh tokens** upon password reset or logout.

## Mapped Scanner Rules
- `GTV-015` (`HIGH`): `allowDangerousEmailAccountLinking: true` or unrestricted `AUTH_TRUST_HOST=true`
- `GTV-016` (`HIGH`): Unvalidated `callbackUrl` / `redirect_uri` / `returnTo` read directly from request query params

## Verification Checklist
- [ ] OAuth flows enforce `state`, PKCE, verified account linking, and strict callback allowlisting
- [ ] OTPs/magic links are CSPRNG-generated, hashed at rest, short-lived, attempt-limited, and single-use
- [ ] Password resets revoke existing sessions and auth responses avoid user enumeration
