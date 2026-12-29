<div align="center">

<img src="docs/assets/guard-the-vibe-logo.svg" alt="Guard the Vibe Logo" width="128" />

# Guard the Vibe v2.0

[![CI](https://github.com/filan20/Guard-The-Vibe/actions/workflows/ci.yml/badge.svg)](https://github.com/filan20/Guard-The-Vibe/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**A stack-aware modular `SKILL.md` security suite (30 skills) and zero-dependency static pre-scanner (43 rules) for vibe-coded applications.**

Compatible with **Claude Code**, **Cursor**, **Antigravity**, **Codex**, **Gemini CLI** and **GitHub Copilot**.

</div>

---

## Why Guard the Vibe?

Vibe coding lets you ship working software in hours, but AI-generated code routinely ships with predictable, high-impact security flaws: leaked `NEXT_PUBLIC_*` secrets, missing auth/IDOR checks, RSC prop over-serialization, open Supabase/Firebase rules, public `/api/cron` endpoints, unauthenticated MCP servers, unsafe `pickle`/`yaml.load`, GraphQL introspection leaks, CDN caching of private responses, Electron `nodeIntegration: true`, unthrottled AI/WhatsApp/SMS endpoints, unverified Stripe/Midtrans/Xendit webhooks, and slopsquatted packages.

**Guard the Vibe v2.0** equips your AI coding agent with **30 focused, stack-routed security skills** and a **self-contained 43-rule static pre-scanner** (`text`, `json`, and `sarif` output) so you can run a senior-level pre-deploy security gate with a single prompt.

---

## Included Modular Skills (30)

### Pre-Deploy Orchestrator (1)
- **`vibe-security-audit`** — Stack-aware Smart Skill Router that detects your repo's stack, runs the bundled `quick_scan.py` pre-scanner, activates only the applicable domain skills, and produces a prioritized `PASS` / `BLOCK` Deploy Gate report.

### Core Web, Auth & Data Security (6)
| Skill | Focus Area | Scanner Rules |
| :--- | :--- | :--- |
| **`secrets-shield`** | Hardcoded API keys, DB URIs, `NEXT_PUBLIC_*` / `VITE_*` leaks, `.env` Git hygiene | `GTV-001`, `GTV-002`, `GTV-003`, `GTV-013` |
| **`auth-idor-guard`** | BOLA/IDOR, BFLA, mass assignment, Supabase RLS (`USING` + `WITH CHECK`), Firebase Rules, JWT hardening | `GTV-004`, `GTV-005`, `GTV-014` |
| **`oauth-otp-guard`** | OAuth2 `state`/PKCE, account pre-hijacking, OTP/magic-link expiry & attempts, open callback redirects | `GTV-015`, `GTV-016` |
| **`injection-xss-guard`** | SQL/NoSQL injection, ORM raw escapes, command injection, SSTI, prototype pollution, XSS & CSRF | `GTV-006` – `GTV-009` |
| **`frontend-boundary-guard`** | RSC/SSR over-serialization, middleware-only auth bypass, `postMessage` origin checks, source maps | `GTV-017`, `GTV-018` |
| **`pii-data-guard`** | API over-fetching, PII log/telemetry scrubbing, encryption at rest & baseline UU PDP / GDPR lifecycle | `GTV-019` |

### API, GraphQL, Realtime, Payments & Business Logic (7)
| Skill | Focus Area | Scanner Rules |
| :--- | :--- | :--- |
| **`api-abuse-guard`** | Rate limiting, AI wallet-draining caps, CORS allowlists, SSRF/cloud metadata & payload limits | `GTV-010`, `GTV-020` |
| **`graphql-trpc-guard`** | GraphQL production introspection, batching/alias limits, nested field auth & tRPC procedure boundaries | `GTV-034` |
| **`realtime-cron-guard`** | `/api/cron/*` `CRON_SECRET`, WebSocket/Socket.IO room auth & CSWSH, zombie SSE AI stream abort | `GTV-021`, `GTV-022` |
| **`payment-webhook-guard`** | Server-side pricing/currency, Stripe/Midtrans/Xendit HMAC verification, idempotency & refunds | `GTV-023` |
| **`business-logic-guard`** | TOCTOU race conditions on balances/coupons/quotas, negative/`NaN` inputs & workflow state machines | `GTV-024` |
| **`webhook-outbound-guard`** | Customer outbound webhooks: delivery-time SSRF, HMAC-SHA256 signing, timeouts & secret exposure | `GTV-042` |
| **`comms-abuse-guard`** | Email, SMS & WhatsApp (Resend/Twilio/Fonnte/WAHA) OTP bombing, header injection & HTML escaping | `GTV-025` |

### AI, Agentic & MCP Security (2)
| Skill | Focus Area | Scanner Rules |
| :--- | :--- | :--- |
| **`prompt-ai-guard`** | System prompt isolation, indirect/multimodal prompt injection, structured output validation & loop caps | `GTV-026` |
| **`mcp-agent-guard`** | MCP server auth & `127.0.0.1` binding, DNS rebinding, tool poisoning, filesystem sandboxing & multi-tenant RAG | `GTV-027` |

### Files, Exports, Crypto, Parsing, Cache & Database Ops (7)
| Skill | Focus Area | Scanner Rules |
| :--- | :--- | :--- |
| **`upload-file-guard`** | Path traversal, magic-byte validation, Zip Slip, SVG stored XSS, EXIF stripping & private signed URLs | `GTV-028` |
| **`pdf-export-guard`** | CSV/Excel formula injection (DDE), Puppeteer/Playwright/WeasyPrint PDF SSRF & `file://` local file read | `GTV-041` |
| **`crypto-token-guard`** | CSPRNG vs `Math.random()`, constant-time secret comparison, AES-256-GCM & Argon2/scrypt/bcrypt | `GTV-029` |
| **`deserialization-xml-guard`** | Unsafe `pickle`, PyYAML `yaml.load`, `torch.load`, PHP `unserialize` RCE & XML External Entity (XXE) | `GTV-037` |
| **`regex-dos-guard`** | ReDoS nested quantifiers, user-controlled `new RegExp`/`re.compile` & image-resize OOM bounds | `GTV-040` |
| **`cache-cdn-guard`** | Web Cache Deception, private response caching, tenant-scoped Redis keys & `X-Forwarded-Host` poisoning | `GTV-039` |
| **`db-migration-backup-guard`** | Destructive schema resets (`force: true`, `drop_all`, `migrate:fresh`), public SQLite/dumps & timeouts | `GTV-038` |

### Supply Chain, Cloud, CI/CD, Observability, Desktop & Mobile (7)
| Skill | Focus Area | Scanner Rules |
| :--- | :--- | :--- |
| **`audit-observability-guard`** | Tamper-resistant security audit logs, silent auth `catch {}` blocks, CRLF log forging & header redaction | `GTV-043` |
| **`dep-supplychain-guard`** | AI slopsquatting, typosquatting, wildcard versions, lockfiles, `postinstall` hooks, CDN SRI & CVEs | `GTV-030` |
| **`deploy-hardening-guard`** | `DEBUG=False`, TLS verification, HTTP security headers, Dockerfile non-root/pinning & exposed `/docs` | `GTV-011`, `GTV-012`, `GTV-031` |
| **`serverless-edge-guard`** | Warm-instance state leaks, Supabase `verify_jwt`, `wrangler.toml` secrets & Lambda recursive billing loops | `GTV-035` |
| **`cicd-pipeline-guard`** | GitHub Actions script injection, `pull_request_target`, SHA pinning, minimal `permissions` & IaC hygiene | `GTV-032` |
| **`browser-extension-guard`** | Electron `nodeIntegration`/`contextIsolation`/`webSecurity` & Chrome MV3 `<all_urls>` / CSP hardening | `GTV-036` |
| **`mobile-app-guard`** | Expo/React Native/Flutter Keychain/Keystore vs `AsyncStorage`, deep links & Android/iOS manifest hardening | `GTV-033` |

---

## Quick Install

### Linux / macOS

```bash
git clone https://github.com/filan20/Guard-The-Vibe.git
cd Guard-The-Vibe

# Targets: claude | cursor | antigravity | codex | gemini | copilot | project
# Packs:   all (30 skills, default) | core | web | ai | mobile | desktop
./install.sh --target claude
./install.sh --target cursor --pack web
./install.sh --target antigravity --pack all
./install.sh --target gemini
./install.sh --target copilot
```

### Windows (PowerShell)

```powershell
git clone https://github.com/filan20/Guard-The-Vibe.git
cd Guard-The-Vibe

.\install.ps1 -Target claude
.\install.ps1 -Target cursor -Pack web
.\install.ps1 -Target antigravity -Pack all
.\install.ps1 -Target gemini
.\install.ps1 -Target copilot
```

### Optional CLI Install (`gtv-scan`)

Because the canonical scanner is also bundled inside `skills/vibe-security-audit/scripts/quick_scan.py`, global skill installs work out of the box. You can also install the standalone CLI globally:

```bash
pipx install git+https://github.com/filan20/Guard-The-Vibe.git
# or
uvx --from git+https://github.com/filan20/Guard-The-Vibe.git gtv-scan .
```

---

## How to Use with Your AI Agent

Prompt your coding agent naturally before pushing or deploying:

- *"Run `vibe-security-audit` on this repository before I deploy."*
- *"Use `frontend-boundary-guard`, `cache-cdn-guard` and `pii-data-guard` to check my Next.js Server Components and API caching."*
- *"Audit my MCP server and pgvector RAG queries with `mcp-agent-guard` and `prompt-ai-guard`."*
- *"Check my Midtrans / Xendit / Stripe checkout and customer webhooks with `payment-webhook-guard`, `business-logic-guard` and `webhook-outbound-guard`."*
- *"Review my Electron window config, PDF export endpoint and `.github/workflows` with `browser-extension-guard`, `pdf-export-guard` and `cicd-pipeline-guard`."*

---

## Zero-Dependency Pre-Scanner (`quick_scan.py` / `gtv-scan`)

Run locally or inside CI (Python 3.10+, zero third-party dependencies):

```bash
# Human-readable terminal output
python scripts/quick_scan.py .

# JSON or GitHub Code Scanning SARIF 2.1.0 output
python scripts/quick_scan.py . --format json
python scripts/quick_scan.py . --format sarif > gtv-results.sarif

# Filter by skill, exclude paths, and fail CI on high/critical findings
python scripts/quick_scan.py . --skill secrets-shield --exclude examples --fail-on high
```

See [docs/rules-reference.md](docs/rules-reference.md) for the complete `GTV-001` – `GTV-043` rule catalog, inline `gtv-ignore` comments, and `.gtvignore` usage.

---

## Repository Structure

```text
Guard-The-Vibe/
├── skills/
│   ├── vibe-security-audit/          # Orchestrator + bundled scripts/quick_scan.py
│   └── <29 domain skills>/SKILL.md   # Standardized v2 modular security skills
├── scripts/quick_scan.py             # Backward-compatible scanner shim
├── examples/
│   ├── vulnerable-vibe-app/          # Demo fixtures triggering all 43 rules
│   └── clean-vibe-app/               # Positive control (must produce 0 findings)
├── tests/                            # Contract, 43-rule, CLI/SARIF & installer tests
├── docs/                             # Brand SVG logo & rules-reference.md
├── install.sh                        # Linux/macOS 7-target + 6-pack installer
├── install.ps1                       # Windows PowerShell 7-target + 6-pack installer
├── pyproject.toml                    # `gtv-scan` CLI packaging & ruff config
└── .github/workflows/                # Automated CI & GitHub Release workflows
```

## License

MIT
