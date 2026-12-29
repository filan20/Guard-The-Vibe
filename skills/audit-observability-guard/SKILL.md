---
name: audit-observability-guard
description: Ensure security-critical actions produce tamper-resistant structured audit logs, prevent silent exception swallowing on auth checks, block CRLF log forging and stop Authorization header logging.
---

# Security Audit & Observability Guard

While `pii-data-guard` ensures secrets and personal data stay **out** of logs, `audit-observability-guard` ensures security-critical events are reliably recorded, exceptions around auth/payment checks are never silently swallowed, and logs cannot be forged.

## When to Activate
- Production multi-user apps, admin panels, B2B SaaS, or financial systems requiring accountability, incident forensics, and anomaly alerting.

## Mandatory Checks

### 1. Never Silently Swallow Security Exceptions
Never wrap auth verification, JWT parsing, RBAC checks, or webhook signature verification in an empty `catch {}` or `except: pass` block that falls through:
- **Vulnerable:**
  ```js
  try {
    verifySignature(rawBody, sig);
  } catch (e) {}
  ```
- **Secure:** Log the verification failure (with correlation ID, never raw secrets) and fail closed by returning `401`/`403` immediately.

### 2. Structured Security Audit Trail for Sensitive Actions
Emit immutable structured JSON audit records (`timestamp`, `actorId`, `tenantId`, `action`, `targetId`, `ip`, `outcome`) for high-risk events:
- Login failures/lockouts, password/email/MFA changes, OAuth linking
- Role/permission changes, API key creation/revocation, webhook secret rotation
- Admin impersonation, bulk data exports, payment/credit manual adjustments

### 3. Prevent Log Forging (CRLF Injection) & Header Leaks
- Use structured JSON loggers (`pino`, `structlog`, `slog`) instead of string-concatenated plaintext logs so user inputs containing `\r\n` cannot forge fake log lines.
- Never log `req.headers.authorization`, `Cookie`, `Set-Cookie`, or `x-api-key` headers in HTTP request logging middleware:
  - **Vulnerable:** `console.log("Auth header:", req.headers.authorization);`
  - **Secure:** Redact `req.headers.authorization` and `req.headers.cookie` globally in logger redact config.

## Mapped Scanner Rules
- `GTV-043` (`MEDIUM`): `Authorization` header written to logs or silent empty `catch {}` block swallowing auth/signature verification errors

## Verification Checklist
- [ ] Zero empty `catch`/`except` blocks surround auth, JWT, RBAC, or signature verification
- [ ] High-risk auth, admin, and billing actions write structured, append-only audit events
- [ ] HTTP logging middleware globally redacts `Authorization`, `Cookie`, and API key headers
