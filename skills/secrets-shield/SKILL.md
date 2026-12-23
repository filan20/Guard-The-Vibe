---
name: secrets-shield
description: Detect and eliminate hardcoded API keys, exposed client-side environment variables, tracked .env files and secret leakage in vibe-coded projects.
---

# Secrets Shield

Vibe-coded apps frequently leak private credentials into source code, browser bundles or public Git commits. Use this skill before committing or deploying any project.

## Mandatory Checks

### 1. Hardcoded Credentials in Source Code
Search for literal secrets across all source, config and test files:
- AI keys: `sk-`, `sk-proj-`, `sk-ant-`, `AIza`
- Cloud & Git: `AKIA`, `ghp_`, `github_pat_`, `glpat-`
- Payments: `sk_live_`, `rk_live_`, `whsec_`, `SB-Mid-server-`, `Mid-server-`, `xnd_production_`
- Databases & Auth: `postgres://user:pass@`, `mongodb+srv://`, `JWT_SECRET = "..."`, private PEM keys (`-----BEGIN ... PRIVATE KEY-----`)

### 2. Frontend / Client-Bundle Secret Exposure (Critical Vibe-Coding Trap)
Verify that **NO private secret** is prefixed with a client-exposed env prefix:
- Next.js: `NEXT_PUBLIC_*`
- Vite: `VITE_*`
- Create React App: `REACT_APP_*`
- Nuxt: `NUXT_PUBLIC_*`
- Expo: `EXPO_PUBLIC_*`

Flag immediately if keys like `SUPABASE_SERVICE_ROLE_KEY`, `OPENAI_API_KEY`, `STRIPE_SECRET_KEY`, `DATABASE_URL` or `FIREBASE_PRIVATE_KEY` appear in client components (`"use client"`), browser JS or public env prefixes. Move those calls to server-side API routes or Server Actions.

### 3. Git & `.gitignore` Hygiene
- Ensure `.env`, `.env.local`, `.env.production`, `*.pem`, `*.key` and service-account JSON files are listed in `.gitignore`.
- Check `git ls-files` to verify no `.env` file is already tracked in Git.
- Provide a clean `.env.example` containing only placeholder values (`OPENAI_API_KEY=your-key-here`).

### 4. Remediation & Rotation Protocol
If a real secret was ever committed to Git (even if deleted in a later commit):
1. Tell the user clearly that **deleting the line is NOT enough** because Git history retains it.
2. Instruct them to **revoke and rotate the leaked key immediately** in the provider dashboard.
3. Move secret loading to environment variables (`process.env.*` / `os.environ.get(...)`) with fail-fast startup validation.
