---
name: secrets-shield
description: Detect and eliminate hardcoded API keys, database connection credentials, exposed client-side environment variables, tracked .env files and Git history secret leaks.
---

# Secrets Shield

Vibe-coded apps frequently leak private credentials into source code, browser bundles, database URIs, or public Git commits.

## When to Activate
- Always active during `vibe-security-audit` and before any `git push` or deployment.
- Any repository containing `.env*`, API integrations, BaaS configs, or database connection strings.

## Mandatory Checks

### 1. Hardcoded Credentials & Database URIs
Search source, config, and test files for literal secrets:
- AI & Cloud: `sk-`, `sk-proj-`, `sk-ant-`, `AIza`, `AKIA`, `ghp_`, `github_pat_`, `glpat-`
- Payments: `sk_live_`, `rk_live_`, `whsec_`, `SB-Mid-server-`, `Mid-server-`, `xnd_production_`
- Databases & PEM keys: `postgres://user:pass@`, `mongodb+srv://user:pass@`, `redis://:pass@`, `-----BEGIN ... PRIVATE KEY-----`
- **Vulnerable:** `const db = new Pool({ connectionString: "postgres://admin:ProdPass123@db.host/app" });`
- **Secure:** `const db = new Pool({ connectionString: requireEnv("DATABASE_URL") });`

### 2. Frontend / Client-Bundle Secret Exposure
Verify **NO private secret** is prefixed with a client-exposed env prefix (`NEXT_PUBLIC_*`, `VITE_*`, `REACT_APP_*`, `NUXT_PUBLIC_*`, `EXPO_PUBLIC_*`) or imported inside client components (`"use client"`):
- **Vulnerable:** `process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY`
- **Secure:** Keep `SUPABASE_SERVICE_ROLE_KEY` server-only inside API routes or Server Actions; expose only the public anon key on the client.

### 3. Git, Service Account & `.gitignore` Hygiene
- Ensure `.env`, `.env.local`, `.env.production`, `*.pem`, `*.key`, and Firebase/GCP service-account JSON files are in `.gitignore`.
- Run `git ls-files` to confirm no real `.env` file is tracked in Git.
- Maintain a clean `.env.example` containing only safe placeholder values.

### 4. Rotation Protocol for Historical Leaks
If a real secret was ever committed to Git:
1. Tell the user clearly that deleting the line in a new commit is **not enough** because Git history retains it.
2. Instruct them to **revoke and rotate the key immediately** in the provider dashboard before rewriting history if needed.

## Mapped Scanner Rules
- `GTV-001` (`CRITICAL`): Hardcoded API keys and tokens (OpenAI, Anthropic, Stripe, AWS, GitHub, GitLab, Google, Midtrans, Xendit)
- `GTV-002` (`CRITICAL`): Private PEM key material committed in source
- `GTV-003` (`CRITICAL`): Private secret exposed via frontend public env prefix
- `GTV-013` (`CRITICAL`): Hardcoded database connection URI containing credentials

## Verification Checklist
- [ ] `git ls-files` shows zero tracked `.env` or `.pem`/`.key` files
- [ ] All private secrets load strictly from server-side environment variables with fail-fast startup checks
- [ ] `quick_scan.py --skill secrets-shield .` returns 0 findings (or verified false positives only)
