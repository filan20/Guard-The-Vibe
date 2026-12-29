---
name: pii-data-guard
description: Prevent API over-fetching, sensitive PII leakage in responses, logs and analytics, unencrypted personal data storage and baseline UU PDP / GDPR compliance gaps.
---

# PII & Data Privacy Guard

AI-generated endpoints frequently return entire ORM rows (`SELECT *`, raw Prisma/Eloquent models) straight to the client or dump full user objects into logs and analytics, exposing sensitive personal data and violating **UU PDP (Indonesia)** / **GDPR** fundamentals.

## When to Activate
- Any application storing user profiles, identity documents (`NIK`/`KTP`/`NPWP`/SSN), phone numbers, addresses, medical/financial records, or integrating Sentry, PostHog, Mixpanel, or session replay.

## Mandatory Checks

### 1. Explicit Field Projection (Anti Over-Fetching)
Never return raw database models directly in API JSON responses:
- **Vulnerable:** `return res.json(await prisma.user.findUnique({ where: { id } }));`
- **Secure:** Use explicit `select` / response serializers (`{ id, name, avatarUrl }`) so `passwordHash`, `resetToken`, `nik`, `phone`, and internal flags never leave the server unintentionally.

### 2. Zero PII in Logs, Errors & Telemetry
- Never log passwords, password hashes, access/refresh tokens, credit card numbers, CVVs, or government IDs (`nik`, `ktp`, `ssn`):
  - **Vulnerable:** `console.log("User signup payload:", req.body.password, req.body.nik);`
  - **Secure:** Log only opaque identifiers (`userId`, `requestId`) and apply structured redaction filters in Pino/Winston/Python logging.
- Configure Sentry (`sendDefaultPii: false`), PostHog, and session replay tools to mask inputs and strip emails, tokens, and identity numbers.

### 3. Sensitive Data Minimization & At-Rest Protection
- Collect only the fields strictly required for the product feature.
- Encrypt highly sensitive identity/financial fields at rest (application-level envelope encryption or DB KMS encryption) and mask them in UI displays (e.g. `****-****-1234`).

### 4. Baseline UU PDP & GDPR Lifecycle Hygiene
- Provide a real server-side account deletion / anonymization flow (`DELETE /api/account`) that cascades or anonymizes dependent tables and revokes active tokens/storage objects.
- Define retention periods for logs, temporary exports, and inactive user uploads.

## Mapped Scanner Rules
- `GTV-019` (`HIGH`): Sensitive PII or credential fields (`password`, `nik`, `ktp`, `creditCard`, `accessToken`, etc.) written to `console.log` or application loggers

## Verification Checklist
- [ ] All user/profile API endpoints use explicit field allowlists (DTOs / `select`)
- [ ] Application logs, error trackers, and analytics scrub passwords, tokens, and national IDs
- [ ] Account deletion cascades/anonymizes personal data and sensitive identity fields are protected at rest
