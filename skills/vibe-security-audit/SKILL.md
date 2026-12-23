---
name: vibe-security-audit
description: Run a comprehensive pre-deploy security audit on vibe-coded applications across secrets, auth/IDOR, injections, API abuse, LLM safety, payments, file uploads, dependencies and deployment hardening.
---

# Vibe Security Audit (Pre-Deploy Gate)

Use this skill whenever the user asks to audit, harden or review an AI-generated or rapidly built application before pushing to GitHub or deploying to production.

## Workflow

### Step 1: Map the Attack Surface
Quickly identify:
- Tech stack (Next.js, React/Vite, Express, FastAPI, Django, Laravel, Go, Rust)
- Database & BaaS (PostgreSQL, MongoDB, Supabase, Firebase)
- External paid APIs (OpenAI, Anthropic, Gemini, Stripe, Midtrans, Xendit, AWS/GCP)
- Entry points (API routes, Server Actions, webhooks, file upload handlers, auth flows)

### Step 2: Run the Automated Pre-Scanner
If Python 3 is available, run the bundled zero-dependency scanner first to catch obvious patterns quickly:
```bash
python scripts/quick_scan.py .
```
Treat scanner output as a **starting signal**, not a complete audit. Always perform manual code inspection on auth, business logic and database rules.

### Step 3: Execute Focused Security Checks
Walk through the applicable domain skills in priority order:
1. `secrets-shield`: hardcoded keys, `.env` tracking, `NEXT_PUBLIC_*` / `VITE_*` leakage
2. `auth-idor-guard`: missing auth middleware, IDOR ownership checks, mass assignment, Supabase RLS / Firebase Rules
3. `injection-xss-guard`: raw SQL, shell execution, `eval`, `dangerouslySetInnerHTML`, `v-html`, CSRF
4. `api-abuse-guard`: rate limiting (especially auth & paid AI endpoints), CORS, SSRF, body size caps
5. `payment-webhook-guard`: server-side price calculation, webhook HMAC verification, idempotency
6. `prompt-ai-guard`: prompt injection isolation, tool permission boundaries, output validation
7. `upload-file-guard`: filename traversal, magic-byte validation, SVG XSS, private bucket policies
8. `dep-supplychain-guard`: AI-hallucinated packages (slopsquatting), lockfiles, known CVEs
9. `deploy-hardening-guard`: `DEBUG=False`, security headers, Docker non-root, log PII scrubbing

### Step 4: Produce a Clear, Actionable Report
Group findings by severity:
- **CRITICAL** (block deploy immediately: leaked secrets, missing auth/IDOR, SQLi/RCE, unverified payment webhooks, open database rules)
- **HIGH** (fix before public launch: missing rate limits on AI/login, XSS, SSRF, `DEBUG=True`, CORS wildcard with credentials)
- **MEDIUM** (hardening: missing security headers, unpinned dependencies, Docker running as root, verbose stack traces)
- **LOW** (hygiene: missing `.env.example`, minor logging improvements)

For every finding include:
1. Exact `file:line`
2. Concrete exploit scenario in plain language
3. Minimal, drop-in secure fix that preserves existing functionality

### Step 5: Safe Remediation Guardrails
- Never delete or break core user features to silence a warning.
- Never print real secret values in reports or commit messages (mask all but the first 4 chars).
- After applying fixes, re-run the project's test suite and `quick_scan.py` to confirm zero regressions.
