---
name: vibe-security-audit
description: Run a comprehensive, stack-aware pre-deploy security audit across all 29 Guard the Vibe domains (secrets, auth/IDOR, OAuth/OTP, injections, frontend boundaries, PII, API abuse, GraphQL/tRPC, realtime/cron, payments, business logic, outbound webhooks, comms, LLM, MCP/agents, uploads, PDF/CSV exports, crypto, deserialization/XXE, ReDoS, cache/CDN, DB migrations, audit logging, dependencies, deployment, serverless/edge, CI/CD, desktop/extensions and mobile).
---

# Vibe Security Audit (Pre-Deploy Gate v2)

Use this orchestrator skill whenever the user asks to audit, harden, or review an AI-generated or rapidly built application before pushing to GitHub or deploying to production.

## Workflow

### Step 1: Detect Stack & Attack Surface (Smart Skill Routing)
Inspect the repository root, manifests, and routes first so you only load the domain skills relevant to the target codebase:

| Always-On Core Gate | Stack / Signal Detected | Conditional Domain Skill(s) to Activate |
| :--- | :--- | :--- |
| `secrets-shield` | Next.js, Nuxt, Vite, SvelteKit, React (`"use client"`, `postMessage`) | `frontend-boundary-guard` |
| `auth-idor-guard` | NextAuth/Auth.js, Clerk, Supabase Auth, Passport, `/otp`, `/magic-link` | `oauth-otp-guard` |
| `injection-xss-guard` | User/Customer models, Prisma/Drizzle/Django/Laravel ORM, Sentry/PostHog | `pii-data-guard` |
| `api-abuse-guard` | Apollo, GraphQL Yoga, Hasura, Pothos, `@trpc/server` | `graphql-trpc-guard` |
| `dep-supplychain-guard` | Socket.IO, `ws`, Supabase Realtime, SSE, `/api/cron`, BullMQ/Inngest | `realtime-cron-guard` |
| `deploy-hardening-guard` | Stripe, Midtrans, Xendit, checkout/webhook routes | `payment-webhook-guard` |
| | Coupons, referrals, wallets, credits, multi-step onboarding/approval | `business-logic-guard` |
| | Customer-configured outbound webhooks / Slack / Discord / Zapier hooks | `webhook-outbound-guard` |
| | Resend, Nodemailer, SendGrid, Twilio, WhatsApp Gateway (Fonnte/WAHA) | `comms-abuse-guard` |
| | OpenAI, Anthropic, Gemini, Vercel AI SDK, LangChain | `prompt-ai-guard` |
| | `mcp.json`, `@modelcontextprotocol/*`, FastMCP, `pgvector`, Pinecone/Qdrant | `mcp-agent-guard` |
| | File uploads (`multer`, `UploadFile`), S3/R2/GCS/Supabase Storage | `upload-file-guard` |
| | Puppeteer, Playwright, WeasyPrint, CSV/Excel exports (`xlsx`, `papaparse`) | `pdf-export-guard` |
| | Custom token/OTP/API-key generators, encryption, HMAC helpers | `crypto-token-guard` |
| | `pickle`, `yaml.load`, `torch.load`, PHP `unserialize`, XML/RSS parsers | `deserialization-xml-guard` |
| | Custom validation regexes, dynamic `RegExp`, image resize endpoints | `regex-dos-guard` |
| | `Cache-Control`, `revalidate`, Cloudflare/Nginx cache, Redis | `cache-cdn-guard` |
| | ORM migrations (`prisma`, `sequelize`, `alembic`), SQLite, backup scripts | `db-migration-backup-guard` |
| | Admin panels, B2B SaaS audit logs, structured logging middleware | `audit-observability-guard` |
| | `wrangler.toml`, `supabase/functions/`, `vercel.json`, AWS Lambda | `serverless-edge-guard` |
| | `.github/workflows/*.yml`, Terraform, deploy shell scripts | `cicd-pipeline-guard` |
| | Electron (`BrowserWindow`), Tauri, Chrome Extension (`manifest.json`) | `browser-extension-guard` |
| | Expo (`app.json`), React Native, Flutter (`pubspec.yaml`), `AndroidManifest.xml` | `mobile-app-guard` |

### Step 2: Run the Bundled Pre-Scanner
If Python 3.10+ is available, run the bundled zero-dependency scanner first (either via the installed CLI or the `scripts/quick_scan.py` shipped inside this skill's folder):
```bash
# If installed via pipx / uvx / pip:
gtv-scan .

# Or using the script bundled inside this skill directory:
python <this-skill-dir>/scripts/quick_scan.py .
```
Treat scanner findings (`GTV-001` through `GTV-043`) as a **fast starting signal**, not a complete audit. Always perform manual review of auth boundaries, database policies, and business logic.

### Step 3: Execute Activated Domain Skills
Walk through the **Always-On Core Gate** first, then every conditionally activated skill from Step 1. For each domain, verify both code patterns and configuration/schema files (`.sql`, `.rules`, `Dockerfile`, `.github/workflows/`, `next.config.*`, `supabase/config.toml`, `manifest.json`).

### Step 4: Produce a Clear Deploy Gate Report
Start the report with an explicit verdict:
- **Deploy Gate: `BLOCK`** — any `CRITICAL` finding exists (or unmitigated `HIGH` on public auth/payment/AI billing endpoints).
- **Deploy Gate: `PASS WITH WARNINGS`** — only `MEDIUM`/`LOW` hardening items remain.
- **Deploy Gate: `PASS`** — no actionable findings.

Group findings by severity (`CRITICAL` → `HIGH` → `MEDIUM` → `LOW`). For every finding include:
1. Rule / Skill tag + exact `file:line`
2. Concrete exploit scenario in plain language
3. Minimal, drop-in secure fix preserving existing behavior

### Step 5: Safe Remediation Guardrails
- Never delete or break core user features just to silence a finding.
- Never print raw secrets in reports, terminal output, or commit messages (mask all but the first 4 characters).
- After applying fixes, re-run the project's test suite and `quick_scan.py` (using `--fail-on high`) to verify zero regressions.
