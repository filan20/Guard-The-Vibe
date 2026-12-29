---
name: business-logic-guard
description: Detect TOCTOU race conditions on balances, credits and coupons, negative or NaN quantity exploits, workflow step-skipping and free-tier quota bypasses in vibe-coded SaaS apps.
---

# Business Logic & Race-Condition Guard

Even when authentication and SQL queries are secure, AI-generated SaaS flows often break under concurrent requests, malformed numbers, or out-of-order API calls—letting attackers redeem coupons infinitely, spend negative amounts, or skip paid workflow steps.

## When to Activate
- Repositories implementing credit/token balances, promo/coupon redemption, referral rewards, inventory reservations, seat limits, or multi-step onboarding/approval flows.

## Mandatory Checks

### 1. Atomic Operations Against TOCTOU Race Conditions
Never read a balance, quota, or coupon usage count into application memory, check it in JS/Python, and write back in a separate query (parallel requests will all pass the check!):
- **Vulnerable:**
  ```js
  const user = await db.users.findUnique({ where: { id } });
  if (user.credits >= cost) {
    const credits = user.credits - cost;
    await db.users.update({ where: { id }, data: { credits } });
  }
  ```
- **Secure:** Execute an atomic conditional update inside a DB transaction (`UPDATE users SET credits = credits - $1 WHERE id = $2 AND credits >= $1 RETURNING credits`) or use `SELECT ... FOR UPDATE` / `UNIQUE (user_id, coupon_id)` constraints.

### 2. Strict Numeric & Boundary Validation
- Validate every numeric input (`quantity`, `amount`, `credits`, `discount`) with finite bounds: positive integer (`>= 1` and `<= MAX_LIMIT`), explicitly rejecting negative values, `0`, `NaN`, `Infinity`, and floating-point precision drift (store money in integer minor units / `Decimal`).

### 3. Server-Side State Machine Enforcement
- Validate allowed state transitions on the server (e.g. `draft -> pending_payment -> paid -> fulfilled`) so a client cannot jump directly to `/api/orders/complete` or re-trigger a one-time reward endpoint.

### 4. Quota & Free-Tier Abuse Resistance
- Tie free-tier AI credits and trial quotas to immutable workspace/account records enforced server-side, normalize email aliases where appropriate, and ensure concurrent API calls cannot bypass daily limits.

## Mapped Scanner Rules
- `GTV-024` (`HIGH`): Non-atomic balance or credit decrement outside a database transaction or row lock (TOCTOU race condition risk)

## Verification Checklist
- [ ] All balance, credit, inventory, and coupon mutations use atomic conditional SQL or row-level locks (`FOR UPDATE`)
- [ ] Numeric inputs reject negative numbers, zero, `NaN`, `Infinity`, and unsafe floats
- [ ] Multi-step workflows enforce valid state transitions strictly on the server
