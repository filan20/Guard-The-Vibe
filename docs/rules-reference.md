# Guard the Vibe v2.0 — Static Scanner Rules Reference

`quick_scan.py` (`gtv-scan`) ships **43 zero-dependency static rules** (`GTV-001` through `GTV-043`) with 100% coverage across all 29 domain skills.

## Rules Catalog

| Rule ID | Severity | Mapped Skill | Summary |
| :--- | :--- | :--- | :--- |
| `GTV-001` | `CRITICAL` | `secrets-shield` | Hardcoded API keys/tokens (OpenAI, Anthropic, Stripe `sk_live_`/`rk_live_`/`whsec_`, AWS, GitHub, GitLab, Google, Midtrans, Xendit) |
| `GTV-002` | `CRITICAL` | `secrets-shield` | Private PEM key material committed in source |
| `GTV-003` | `CRITICAL` | `secrets-shield` | Private secret exposed via frontend public env prefix (`NEXT_PUBLIC_*`, `VITE_*`, `REACT_APP_*`, `NUXT_PUBLIC_*`, `EXPO_PUBLIC_*`) |
| `GTV-004` | `CRITICAL` | `auth-idor-guard` | Open Firebase security rules (`allow read/write: if true`) or permissive Supabase `USING (true)` policy |
| `GTV-005` | `CRITICAL` | `auth-idor-guard` | Hardcoded fallback JWT or app secret (`\|\|`, `??`, or Python `os.getenv` default) |
| `GTV-006` | `CRITICAL` | `injection-xss-guard` | SQL injection via string interpolation (single/multi-line) or string concatenation |
| `GTV-007` | `CRITICAL` | `injection-xss-guard` | OS shell execution (`shell=True`, `os.system`, `child_process.exec`) |
| `GTV-008` | `HIGH` | `injection-xss-guard` | Dynamic code execution via `eval` or `new Function` |
| `GTV-009` | `HIGH` | `injection-xss-guard` | Unsafe raw HTML sink (`dangerouslySetInnerHTML`, `v-html`, `.innerHTML`, `mark_safe`, `\|safe`) |
| `GTV-010` | `HIGH` | `api-abuse-guard` | Permissive CORS wildcard configuration (`*`) |
| `GTV-011` | `HIGH` | `deploy-hardening-guard` | Debug mode hardcoded to `true`/`True` (`DEBUG`, `APP_DEBUG`) |
| `GTV-012` | `MEDIUM` | `deploy-hardening-guard` | TLS certificate verification disabled (`verify=False`, `rejectUnauthorized: false`, `InsecureSkipVerify: true`) |
| `GTV-013` | `CRITICAL` | `secrets-shield` | Hardcoded database connection URI with credentials (`postgres://`, `mongodb+srv://`, `mysql://`, `redis://`) |
| `GTV-014` | `CRITICAL` | `auth-idor-guard` | Insecure JWT verification (`algorithms: ["none"]` or signature verification disabled) |
| `GTV-015` | `HIGH` | `oauth-otp-guard` | `allowDangerousEmailAccountLinking: true` or unrestricted `AUTH_TRUST_HOST=true` |
| `GTV-016` | `HIGH` | `oauth-otp-guard` | Unvalidated OAuth `callbackUrl` / `redirect_uri` / `returnTo` from request query |
| `GTV-017` | `HIGH` | `frontend-boundary-guard` | `window.addEventListener("message", ...)` without `event.origin` validation |
| `GTV-018` | `MEDIUM` | `frontend-boundary-guard` | Production browser source maps explicitly enabled in framework config |
| `GTV-019` | `HIGH` | `pii-data-guard` | Sensitive PII or credentials (`password`, `nik`, `ktp`, `creditCard`, `accessToken`, etc.) written to logs |
| `GTV-020` | `CRITICAL` | `api-abuse-guard` | Cloud metadata endpoint reference (`169.254.169.254`) or unvalidated user-URL SSRF fetch |
| `GTV-021` | `HIGH` | `realtime-cron-guard` | Cron endpoint handler missing `CRON_SECRET` or `authorization` check |
| `GTV-022` | `HIGH` | `realtime-cron-guard` | WebSocket / Socket.IO server configured with wildcard CORS `origin: "*"` |
| `GTV-023` | `CRITICAL` | `payment-webhook-guard` | Client-supplied `amount` or `price` passed directly to payment charge/checkout |
| `GTV-024` | `HIGH` | `business-logic-guard` | Non-atomic balance/credit decrement outside transaction or row lock (TOCTOU risk) |
| `GTV-025` | `MEDIUM` | `comms-abuse-guard` | Unsanitized user input interpolated into email HTML body or subject |
| `GTV-026` | `HIGH` | `prompt-ai-guard` | Untrusted user input interpolated directly into an LLM `role: "system"` prompt |
| `GTV-027` | `CRITICAL` | `mcp-agent-guard` | MCP server bound to `0.0.0.0` or granted unrestricted root `/` filesystem access |
| `GTV-028` | `CRITICAL` | `upload-file-guard` | Upload filename path traversal (`path.join(..., originalname)`) or `.svg`/`.html` allowlist |
| `GTV-029` | `HIGH` | `crypto-token-guard` | `Math.random()` / Python `random` used for tokens/secrets/OTPs or `md5`/`sha1` on passwords |
| `GTV-030` | `HIGH` | `dep-supplychain-guard` | Wildcard dependency version (`"*"` / `"latest"`) or suspicious `preinstall`/`postinstall` download in `package.json` |
| `GTV-031` | `MEDIUM` | `deploy-hardening-guard` | `Dockerfile` uses `:latest`, `USER root`, or bakes secrets into `ENV`/`ARG` |
| `GTV-032` | `CRITICAL` | `cicd-pipeline-guard` | GitHub Actions `pull_request_target`, `permissions: write-all`, or unsafe `${{ github.event.* }}` inside `run:` |
| `GTV-033` | `HIGH` | `mobile-app-guard` | Insecure mobile token storage (`AsyncStorage` / `SharedPreferences`) or unsafe Android/iOS manifest flags |
| `GTV-034` | `HIGH` | `graphql-trpc-guard` | GraphQL `introspection: true`, `graphiql: true`, or `playground: true` hardcoded enabled |
| `GTV-035` | `CRITICAL` | `serverless-edge-guard` | Serverless/Edge authentication disabled (`verify_jwt = false` or Lambda `AuthType: NONE`) |
| `GTV-036` | `CRITICAL` | `browser-extension-guard` | Insecure Electron `webPreferences` (`nodeIntegration`, `contextIsolation: false`, `webSecurity: false`) or Chrome `<all_urls>` / `unsafe-eval` CSP |
| `GTV-037` | `CRITICAL` | `deserialization-xml-guard` | Unsafe deserialization (`pickle.load(s)`, `yaml.load` without `SafeLoader`, `torch.load` without `weights_only=True`, PHP `unserialize`) or XML `resolve_entities=True` |
| `GTV-038` | `CRITICAL` | `db-migration-backup-guard` | Destructive schema reset flag (`sequelize.sync({ force: true })`, `prisma --force-reset`, `drop_all`, `migrate:fresh`) |
| `GTV-039` | `HIGH` | `cache-cdn-guard` | Public/shared CDN `Cache-Control` (`public` / `s-maxage`) set alongside authenticated user/session context |
| `GTV-040` | `HIGH` | `regex-dos-guard` | User-controlled `new RegExp(req...)` / `re.compile(request...)` or nested-quantifier ReDoS regex literal |
| `GTV-041` | `HIGH` | `pdf-export-guard` | Untrusted request HTML or URL passed directly to Puppeteer/Playwright `page.setContent`/`page.goto` or WeasyPrint |
| `GTV-042` | `HIGH` | `webhook-outbound-guard` | Outbound webhook dispatched without `timeout`/`AbortSignal` or `webhook.secret` leaked in JSON API response |
| `GTV-043` | `MEDIUM` | `audit-observability-guard` | `Authorization` header logged or silent empty `catch {}` block swallowing auth/signature verification errors |

## Suppression & Exclusions

### Inline Ignore
Suppress a verified false positive on a specific line:
```js
el.innerHTML = DOMPurify.sanitize(html); // gtv-ignore: GTV-009
```
Or ignore all rules on that line with `# gtv-ignore` / `// gtv-ignore`.

### `.gtvignore` & `--exclude`
Add paths or glob patterns (one per line) to `.gtvignore` at your repository root, or pass repeatable `--exclude` flags:
```bash
gtv-scan . --exclude examples --exclude "docs/*" --fail-on high
```
