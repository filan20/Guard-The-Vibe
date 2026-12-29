---
name: webhook-outbound-guard
description: Harden user-configured outbound webhooks and integrations against SSRF/DNS rebinding, unsigned payloads, slowloris worker starvation and webhook signing secret leakage.
---

# Outbound Webhook & Integration Guard

While `payment-webhook-guard` secures **inbound** payment callbacks, SaaS apps that allow customers to register **outbound** webhook URLs (Slack, Discord, Zapier, custom endpoints) introduce distinct SSRF, reliability, and secret-exposure risks.

## When to Activate
- Repositories allowing users/tenants to register webhook URLs, event subscriptions, or custom HTTP integration callbacks.

## Mandatory Checks

### 1. Outbound Webhook SSRF & DNS Rebinding Protection
Validate every customer-registered webhook URL both **at registration time** AND **at delivery time** (after DNS resolution):
- Allow `https://` only in production (block `http://`, `file://`, `gopher://`).
- Block loopback (`127.0.0.0/8`, `::1`), RFC1918 private ranges (`10/8`, `172.16/12`, `192.168/16`), link-local/cloud metadata (`169.254.169.254`), and internal Docker/Kubernetes hostnames.
- Disable automatic HTTP redirects (or re-validate every redirect hop).

### 2. Async Delivery, Strict Timeouts & Circuit Breakers
Never dispatch customer webhooks synchronously inside user-facing HTTP handlers or without strict timeouts:
- **Vulnerable:** `await fetch(webhook.url, { method: "POST", body: JSON.stringify(event) });`
- **Secure:** Dispatch asynchronously via a background queue with `signal: AbortSignal.timeout(5000)`, capped response body reads, bounded exponential backoff retries, and auto-disable after consecutive failures.

### 3. Sign Outbound Payloads & Protect Signing Secrets
- Sign every outbound webhook with HMAC-SHA256 over `${timestamp}.${rawBody}` and send `X-Webhook-Timestamp` + `X-Webhook-Signature` so receivers can verify authenticity and reject replays.
- Show the generated signing secret **once on creation**; never return `webhook.secret` in `GET /api/webhooks` list responses.

## Mapped Scanner Rules
- `GTV-042` (`HIGH`): Outbound webhook dispatched without `timeout`/`AbortSignal`, or `webhook.secret` leaked in JSON API response

## Verification Checklist
- [ ] Outbound webhook URLs enforce HTTPS and block private/metadata IPs at delivery time
- [ ] Webhook delivery runs asynchronously with strict timeouts (<= 5s) and retry caps
- [ ] Outbound payloads include HMAC-SHA256 + timestamp headers, and signing secrets are never returned on `GET`
