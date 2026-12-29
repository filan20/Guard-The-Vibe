---
name: crypto-token-guard
description: Eliminate weak randomness (Math.random / Python random) in tokens, API keys and OTPs, prevent timing attacks on secret comparisons and enforce modern encryption and password hashing primitives.
---

# Cryptography & Token Generation Guard

AI coding assistants frequently reach for `Math.random()`, `==` secret comparisons, or legacy hashes (`md5`/`sha1`) when quickly generating API keys, invite codes, reset tokens, or signing helpers.

## When to Activate
- Any codebase generating API keys, session IDs, invite codes, OTPs, password reset tokens, HMAC signatures, encrypted database columns, or custom auth utilities.

## Mandatory Checks

### 1. Cryptographically Secure Randomness (CSPRNG)
Never use `Math.random()` or Python's `random` module for any security-sensitive value (tokens, API keys, OTPs, nonces, invite links):
- **Vulnerable:** `const apiKey = "gtv_" + Math.random().toString(36).slice(2);`
- **Secure:** Use `crypto.randomBytes(32).toString("base64url")` / `crypto.randomInt(100000, 1000000)` (Node.js) or `secrets.token_urlsafe(32)` (Python).

### 2. Constant-Time Secret Comparison
Never compare API keys, webhook signatures, CSRF tokens, or callback tokens using `===` / `==` (vulnerable to timing side-channel leaks):
- **Vulnerable:** `if (req.headers["x-api-key"] === process.env.INTERNAL_KEY)`
- **Secure:** Compare fixed-length digests or equal-length buffers via `crypto.timingSafeEqual(bufA, bufB)` (Node.js) or `hmac.compare_digest(a, b)` (Python).

### 3. Modern Password Hashing & Symmetric Encryption
- Hash passwords strictly with `argon2id`, `scrypt`, or `bcrypt`—never `md5`, `sha1`, or unsalted `sha256`.
- For symmetric encryption (e.g. encrypting stored OAuth tokens or PII), use authenticated encryption (**AES-256-GCM** or **ChaCha20-Poly1305**) with a fresh random nonce/IV per encryption—never ECB mode or a hardcoded static IV.
- Store API keys hashed (`SHA-256` + unique prefix for lookup) in the database so a DB dump does not expose active customer keys.

## Mapped Scanner Rules
- `GTV-029` (`HIGH`): Weak PRNG (`Math.random` / Python `random`) used for tokens/secrets/OTPs or `md5`/`sha1` used on passwords

## Verification Checklist
- [ ] All tokens, OTPs, session IDs, and API keys are generated using CSPRNG (`crypto` / `secrets`)
- [ ] Secret, API key, and webhook comparisons use constant-time equality (`timingSafeEqual` / `hmac.compare_digest`)
- [ ] Passwords use Argon2/scrypt/bcrypt and encrypted fields use AES-256-GCM with unique random IVs
