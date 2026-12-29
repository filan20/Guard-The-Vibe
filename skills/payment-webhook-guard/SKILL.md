---
name: payment-webhook-guard
description: Prevent client-side price tampering, currency mismatches, unverified Stripe/Midtrans/Xendit webhooks, double-crediting bugs and subscription state bypasses.
---

# Payment & Webhook Guard

Payment bugs in vibe-coded SaaS and e-commerce apps translate directly into financial loss. Never trust pricing, currency, or payment status sent from the browser.

## When to Activate
- Repositories integrating Stripe, Midtrans (Snap / Core API), Xendit (Invoice / VA / E-Wallet), LemonSqueezy, Paddle, or custom checkout/wallet flows.

## Mandatory Checks

### 1. Server-Side Price & Currency Calculation
- **Never** accept `price`, `amount`, `unit_amount`, `gross_amount`, `discount`, or `currency` directly from the client request body:
  - **Vulnerable:** `await midtrans.createTransaction({ gross_amount: req.body.amount })`
  - **Secure:** Accept only `productId`/`planId` and validated positive integer `quantity`, then compute authoritative price and currency from your database or provider catalog on the server.
- Verify the webhook's paid `amount` and `currency` match the stored order record before marking an order paid.

### 2. Cryptographic Webhook Signature Verification
Verify signatures against the **raw request body** before mutating any order or subscription state:
- **Stripe:** `stripe.webhooks.constructEvent(rawBody, sigHeader, webhookSecret)`
- **Midtrans:** compute `sha512(order_id + status_code + gross_amount + server_key)` and compare using constant-time `crypto.timingSafeEqual` / `hmac.compare_digest`
- **Xendit:** compare `x-callback-token` in constant time against your configured callback verification token
- Never fulfill an order merely because the user visited `/payment/success?order_id=...`.

### 3. Idempotency, Lifecycle & Ledger Integrity
- Store processed `event_id` / `transaction_id` with a `UNIQUE` database constraint so webhook retries cannot double-credit balances or issue duplicate licenses.
- Handle failure/reversal webhooks (`invoice.payment_failed`, `charge.refunded`, `deny`/`cancel`/`expire`) to revoke or downgrade access cleanly.
- Wrap wallet/credit deductions in database transactions (`SELECT ... FOR UPDATE` / `transaction.atomic()`) and record immutable ledger entries.

## Mapped Scanner Rules
- `GTV-023` (`CRITICAL`): Client-supplied price or amount forwarded directly to a payment flow

## Verification Checklist
- [ ] Checkout creation computes all prices and currencies strictly server-side
- [ ] Every payment webhook verifies cryptographic signatures/tokens in constant time using raw bodies
- [ ] Processed webhook IDs are enforced unique in the database and failure/refund events downgrade state properly
