<div align="center">

<img src="docs/assets/guard-the-vibe-logo.svg" alt="Guard the Vibe Logo" width="128" />

# Guard the Vibe

[![CI](https://github.com/filan20/Guard-The-Vibe/actions/workflows/ci.yml/badge.svg)](https://github.com/filan20/Guard-The-Vibe/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**A modular `SKILL.md` security suite and zero-dependency pre-scanner for vibe-coded applications.**

Compatible with **Claude Code**, **Cursor**, **Antigravity**, **Codex**, **Gemini CLI** and **GitHub Copilot**.

</div>

---

## Why Guard the Vibe?

Vibe coding lets you ship working software in hours, but AI-generated code routinely ships with predictable, high-impact security flaws: leaked `NEXT_PUBLIC_*` secrets, missing auth/IDOR checks, open Supabase/Firebase rules, unthrottled AI endpoints that drain API credits, unverified payment webhooks and hallucinated packages.

**Guard the Vibe** gives your AI coding agent 10 focused, battle-tested security skills so you can run a senior-level pre-deploy security review with a single prompt.

## Included Modular Skills (10)

| Skill | Focus Area | Key Risks Covered |
| :--- | :--- | :--- |
| **`vibe-security-audit`** | Pre-Deploy Orchestrator | Runs the full security gate across all domains, prioritizes `CRITICAL` to `LOW` and proposes safe fixes |
| **`secrets-shield`** | Secrets & Env Hygiene | Hardcoded API keys, `NEXT_PUBLIC_*` / `VITE_*` secret leaks, tracked `.env` files and rotation steps |
| **`auth-idor-guard`** | Auth, IDOR & BaaS Rules | Missing auth middleware, Broken Access Control, mass assignment, Supabase RLS and Firebase Rules |
| **`injection-xss-guard`** | Injection, XSS & CSRF | Raw SQL interpolation, NoSQL operators, `shell=True`, `eval()`, `dangerouslySetInnerHTML` and CSRF |
| **`api-abuse-guard`** | Rate Limits, CORS & SSRF | Wallet-draining protection on AI/LLM routes, login throttling, CORS wildcards and cloud metadata SSRF |
| **`prompt-ai-guard`** | LLM & AI Feature Safety | Prompt injection boundaries, system-prompt leakage, tool least-privilege and structured output validation |
| **`payment-webhook-guard`** | Payments & Webhooks | Server-side pricing, Stripe/Midtrans/Xendit signature verification, webhook idempotency and balance locks |
| **`upload-file-guard`** | Uploads & Storage Buckets | Path traversal, magic-byte validation, SVG stored XSS and private signed-URL storage buckets |
| **`dep-supplychain-guard`** | Dependencies & Lockfiles | AI-hallucinated packages (*slopsquatting*), typosquatting, wildcard versions and CVE audits |
| **`deploy-hardening-guard`** | Production Hardening | `DEBUG=False`, HTTP security headers, non-root Dockerfiles, admin exposure and log PII scrubbing |

## Quick Install

### Linux / macOS

```bash
git clone https://github.com/filan20/Guard-The-Vibe.git
cd guard-the-vibe

# Install globally for your agent (claude, cursor, antigravity, codex or project)
./install.sh --target claude
./install.sh --target cursor
./install.sh --target antigravity
```

### Windows (PowerShell)

```powershell
git clone https://github.com/filan20/Guard-The-Vibe.git
cd guard-the-vibe

.\install.ps1 -Target claude
.\install.ps1 -Target cursor
.\install.ps1 -Target antigravity
```

### Manual Project Install

Copy any folder from `skills/` directly into your repository's `.agents/skills/`, `.claude/skills/` or `.cursor/skills/` directory.

## How to Use with Your AI Agent

Once installed, prompt your coding agent naturally before deploying:

- *"Run `vibe-security-audit` on this repository before I deploy."*
- *"Use `auth-idor-guard` to check every API route and my Supabase RLS policies."*
- *"Check my Stripe / Midtrans checkout and webhook handlers with `payment-webhook-guard`."*
- *"Audit my AI chat endpoint with `api-abuse-guard` and `prompt-ai-guard` so bots cannot drain my OpenAI balance."*

## Zero-Dependency Quick Scanner

Guard the Vibe includes a standalone Python 3 pre-scanner (`scripts/quick_scan.py`) with zero third-party dependencies. Run it locally or inside CI:

```bash
python scripts/quick_scan.py .
python scripts/quick_scan.py . --json
python scripts/quick_scan.py . --fail-on critical
```

Example output against `examples/vulnerable-vibe-app`:

```text
Guard the Vibe quick scan: 7 potential issue(s) found:

[CRITICAL] GTV-001 (secrets-shield) app.js:2 - Possible hardcoded API key or token
           const OPENAI_KEY = "sk-p****[REDACTED]";
[CRITICAL] GTV-003 (secrets-shield) app.js:3 - Private secret exposed via frontend public env prefix
           const SUPABASE_KEY = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;
[CRITICAL] GTV-005 (auth-idor-guard) app.js:4 - Hardcoded fallback JWT or app secret
           const JWT_SECRET = process.env.JWT_SECRET || "super-secret-fallback";
[CRITICAL] GTV-006 (injection-xss-guard) app.js:8 - Potential SQL injection via string interpolation
           const query = `SELECT * FROM orders WHERE id = ${req.params.id}`;
[CRITICAL] GTV-004 (auth-idor-guard) firestore.rules:5 - Firebase open test-mode security rule
           allow read, write: if true;
[HIGH    ] GTV-010 (api-abuse-guard) app.js:7 - Permissive CORS wildcard configuration
           res.setHeader("Access-Control-Allow-Origin", "*");
[HIGH    ] GTV-009 (injection-xss-guard) app.js:14 - Unsafe raw HTML sink (XSS risk)
           el.innerHTML = html;
```

*(Detected secrets are automatically masked with `[REDACTED]` so raw keys are never printed in terminal or CI logs.)*

## Repository Structure

```text
guard-the-vibe/
├── skills/                     # 10 modular SKILL.md security skills
├── scripts/quick_scan.py       # Zero-dependency static pre-scanner
├── examples/vulnerable-vibe-app/ # Intentionally vulnerable demo sample
├── tests/test_quick_scan.py    # Frontmatter & scanner test suite
├── docs/assets/                # Brand SVG logo
├── install.sh                  # Linux/macOS cross-agent installer
├── install.ps1                 # Windows PowerShell cross-agent installer
└── .github/workflows/ci.yml    # Automated lint & test workflow
```

## License

MIT
