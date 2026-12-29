---
name: comms-abuse-guard
description: Protect transactional email, SMS and WhatsApp gateways (Resend, Nodemailer, SendGrid, Twilio, Fonnte, WAHA) against OTP bombing, credit draining, email header injection and HTML template injection.
---

# Email, SMS & WhatsApp Comms Guard

Vibe-coded apps frequently wire up transactional email, SMS, or WhatsApp gateways for OTP verification and notifications. Without strict throttling and input sanitization, bots can trigger SMS/WhatsApp bombing that drains messaging credits or inject phishing links into your brand's emails.

## When to Activate
- Repositories integrating Resend, Nodemailer, SendGrid, Postmark, AWS SES, Twilio, Vonage, or WhatsApp gateways (Meta Cloud API, Fonnte, Wablas, WAHA).

## Mandatory Checks

### 1. Prevent SMS / WhatsApp / Email OTP Bombing & Credit Draining
- Enforce layered throttling on every message-sending endpoint (`/api/send-otp`, `/api/invite`, `/api/contact`):
  - Per destination phone/email cooldown (e.g. max 1 message per 60s, max 5 per 24h)
  - Per IP + per authenticated user rate limit
  - Bot friction (CAPTCHA/Turnstile) on public unauthenticated OTP or contact forms
  - Hard daily provider spend / message cap and international SMS geo-allowlist (blocks expensive SMS pumping to premium-rate prefixes).

### 2. Prevent Email Header & HTML Template Injection
- Strip or reject `\r` and `\n` characters from any user-controlled value placed into email headers (`To`, `Subject`, `Reply-To`, `Cc`, `Bcc`).
- Never interpolate unescaped user input directly into HTML email templates:
  - **Vulnerable:** ``await resend.emails.send({ html: `<p>Hello ${req.body.name}</p>` });``
  - **Secure:** Escape all dynamic text (or use auto-escaping React Email / Jinja2 templates) so attackers cannot inject phishing buttons or spoofed links into emails sent from your domain.

### 3. Sensitive Data Hygiene & Domain Authentication
- Never send plaintext passwords or long-lived session tokens via email, SMS, or WhatsApp—send only short-lived single-use links or OTPs.
- Verify production sending domains configure **SPF**, **DKIM**, and **DMARC** records so attackers cannot spoof your domain.

## Mapped Scanner Rules
- `GTV-025` (`MEDIUM`): Unsanitized user input interpolated directly into email HTML body or subject header

## Verification Checklist
- [ ] OTP, SMS, WhatsApp, and invite endpoints enforce per-recipient cooldowns, IP rate limits, and daily spend caps
- [ ] Email headers reject CR/LF characters and HTML email bodies auto-escape all dynamic variables
- [ ] No plaintext passwords or permanent tokens are transmitted over email, SMS, or WhatsApp
