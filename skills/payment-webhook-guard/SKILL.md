---
name: payment-webhook-guard
description: Prevent client-side price tampering, unverified payment webhooks (Stripe, Midtrans, Xendit), double-crediting bugs and wallet race conditions.
---

# Payment & Webhook Guard

Payment bugs in vibe-coded SaaS and e-commerce apps lead directly to financial loss. Never trust payment state or pricing coming from the browser.

## Mandatory Checks

### 1. Server-Side Price & Plan Calculation
- **Never** accept `price`, `amount`, `discount` or `currency` directly from the client request body when creating a checkout session.
- Accept only `product_id` / `plan_id` and `quantity` (validated integer `>= 1`), then look up the authoritative price from the database or provider catalog on the server.

### 2. Webhook Cryptographic Signature Verification
Every payment webhook handler MUST verify the provider signature using the raw request body before updating any order or subscription:
- **Stripe:** `stripe.webhooks.constructEvent(rawBody, sigHeader, webhookSecret)`
- **Midtrans:** verify SHA-512 `signature_key == sha512(order_id + status_code + gross_amount + server_key)` using constant-time comparison (`hmac.compare_digest` / `crypto.timingSafeEqual`)
- **Xendit:** verify `x-callback-token` in constant time against the configured callback verification token
- Never update paid status simply because the user hit a `/payment/success?order_id=...` redirect URL!

### 3. Idempotency & Race Conditions
- Payment providers retry webhooks. Store processed `event_id` / `transaction_id` with a unique DB constraint so retries do not double-credit user balances or issue duplicate licenses.
- Wrap wallet/credit deductions in database transactions (`transaction.atomic()` / `SELECT ... FOR UPDATE`) to prevent concurrent double-spending.
