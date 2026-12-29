#!/usr/bin/env python3
"""Zero-dependency static pre-scanner for Guard the Vibe v2.0.

Scans vibe-coded repositories across 29 security domains (43 rules: GTV-001 to
GTV-043) using only the Python standard library. Supports inline suppression
(`gtv-ignore`), `.gtvignore`, `--exclude`, `--skill`, and text/JSON/SARIF output.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

VERSION = "2.0.0"

SKIP_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "target",
    "dist",
    "build",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".expo",
    ".dart_tool",
    "vendor",
    "coverage",
    ".pytest_cache",
    ".ruff_cache",
}

SCAN_EXTS = {
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".mjs",
    ".cjs",
    ".vue",
    ".svelte",
    ".php",
    ".rb",
    ".go",
    ".rs",
    ".dart",
    ".kt",
    ".java",
    ".sql",
    ".env",
    ".toml",
    ".yaml",
    ".yml",
    ".json",
    ".rules",
    ".html",
    ".xml",
    ".plist",
    ".sh",
    ".tf",
}

ENV_EXAMPLE_SUFFIXES = (".example", ".sample", ".template")

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1}
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}

IGNORE_RE = re.compile(r"gtv-ignore(?:\s*:\s*([A-Za-z0-9_,\-\s]+))?", re.IGNORECASE)


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str
    skill: str
    title: str
    pattern: re.Pattern[str]
    mask_secret: bool = False
    multiline: bool = False
    scan_comments: bool = False
    file_globs: tuple[str, ...] = ()


@dataclass
class Finding:
    rule_id: str
    severity: str
    skill: str
    title: str
    file: str
    line: int
    snippet: str


# gtv-ignore-file-note: regex definitions below carry inline gtv-ignore markers where needed.
RULES: list[Rule] = [
    Rule(
        id="GTV-001",
        severity="critical",
        skill="secrets-shield",
        title="Possible hardcoded API key or token",
        pattern=re.compile(
            r"(?:"
            r"sk-(?:proj-|ant-)[A-Za-z0-9_\-]{20,}"
            r"|sk-[A-Za-z0-9]{32,}"
            r"|(?:sk|rk)_live_[A-Za-z0-9]{16,}"
            r"|whsec_[A-Za-z0-9]{20,}"
            r"|AKIA[0-9A-Z]{16}"
            r"|ghp_[A-Za-z0-9]{30,}"
            r"|github_pat_[A-Za-z0-9_]{30,}"
            r"|glpat-[A-Za-z0-9_\-]{20,}"
            r"|AIza[0-9A-Za-z_\-]{30,}"
            r"|(?:SB-Mid-server|Mid-server)-[A-Za-z0-9_\-]{16,}"
            r"|xnd_production_[A-Za-z0-9_\-]{20,}"
            r")"
        ),
        mask_secret=True,
        scan_comments=True,
    ),
    Rule(
        id="GTV-002",
        severity="critical",
        skill="secrets-shield",
        title="Private key material committed in source",
        pattern=re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),  # gtv-ignore
        mask_secret=True,
        scan_comments=True,
    ),
    Rule(
        id="GTV-003",
        severity="critical",
        skill="secrets-shield",
        title="Private secret exposed via frontend public env prefix",
        pattern=re.compile(
            r"\b(?:NEXT_PUBLIC|VITE|REACT_APP|NUXT_PUBLIC|EXPO_PUBLIC)_[A-Z0-9_]*"
            r"(?:SECRET|SERVICE_ROLE|PRIVATE_KEY|DATABASE_URL|ADMIN_KEY|API_SECRET|SIGNING_KEY)[A-Z0-9_]*\b"
        ),
    ),
    Rule(
        id="GTV-004",
        severity="critical",
        skill="auth-idor-guard",
        title="Open Firebase or Supabase permissive database security rule",
        pattern=re.compile(
            r"(?:allow\s+(?:read\s*,\s*write|write|read)\s*:\s*if\s+true\b"
            r"|CREATE\s+POLICY\b[^;]{0,240}?\bUSING\s*\(\s*true\s*\))",
            re.IGNORECASE,
        ),
        multiline=True,
        file_globs=("*.rules", "*.sql"),
    ),
    Rule(
        id="GTV-005",
        severity="critical",
        skill="auth-idor-guard",
        title="Hardcoded fallback JWT or app secret",
        pattern=re.compile(
            r"""(?:(?:JWT_SECRET|AUTH_SECRET|NEXTAUTH_SECRET|SESSION_SECRET)\s*(?:\|\||\?\?)\s*['"][^'"]{3,}['"]"""
            r"""|os\.(?:getenv|environ\.get)\(\s*['"](?:JWT_SECRET|AUTH_SECRET|SECRET_KEY)['"]\s*,\s*['"][^'"]{3,}['"]\s*\))"""
        ),
    ),
    Rule(
        id="GTV-006",
        severity="critical",
        skill="injection-xss-guard",
        title="Potential SQL injection via string interpolation or concatenation",
        pattern=re.compile(
            r"""(?:f['"]{1,3}\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^'"]*\{"""
            r"""|`\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{"""
            r"""|(?:query|execute|raw)\s*\(\s*['"]\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^'"]*['"]\s*\+)""",
            re.IGNORECASE,
        ),
        multiline=True,
    ),
    Rule(
        id="GTV-007",
        severity="critical",
        skill="injection-xss-guard",
        title="OS shell execution enabled (command injection risk)",
        pattern=re.compile(
            r"(?:subprocess\.\w+\([^)]*shell\s*=\s*True"  # gtv-ignore
            r"|os\.system\s*\(|child_process\.exec\s*\()"  # gtv-ignore
        ),
    ),
    Rule(
        id="GTV-008",
        severity="high",
        skill="injection-xss-guard",
        title="Dynamic code execution via eval or new Function",
        pattern=re.compile(r"\b(?:eval\s*\(|new\s+Function\s*\()"),  # gtv-ignore
    ),
    Rule(
        id="GTV-009",
        severity="high",
        skill="injection-xss-guard",
        title="Unsafe raw HTML sink (XSS risk)",
        pattern=re.compile(
            r"(?:\bdangerouslySetInnerHTML\b|\bv-html\s*="  # gtv-ignore
            r"|\.innerHTML\s*=|\bmark_safe\s*\(|\|\s*safe\b)"  # gtv-ignore
        ),
    ),
    Rule(
        id="GTV-010",
        severity="high",
        skill="api-abuse-guard",
        title="Permissive CORS wildcard configuration",
        pattern=re.compile(
            r"""(?:Access-Control-Allow-Origin['"]?\s*[:,]\s*['"]\*['"]|allow_origins\s*=\s*\[\s*['"]\*['"]\s*\])"""
        ),
    ),
    Rule(
        id="GTV-011",
        severity="high",
        skill="deploy-hardening-guard",
        title="Debug mode hardcoded to True",
        pattern=re.compile(r"^\s*(?:DEBUG|APP_DEBUG)\s*=\s*true\b", re.IGNORECASE),
    ),
    Rule(
        id="GTV-012",
        severity="medium",
        skill="deploy-hardening-guard",
        title="TLS certificate verification disabled",
        pattern=re.compile(
            r"\b(?:verify\s*=\s*False|rejectUnauthorized\s*:\s*false"  # gtv-ignore
            r"|InsecureSkipVerify\s*:\s*true)\b"  # gtv-ignore
        ),
    ),
    Rule(
        id="GTV-013",
        severity="critical",
        skill="secrets-shield",
        title="Hardcoded database connection URI with credentials",
        pattern=re.compile(
            r"(?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql|mariadb|rediss?)://"
            r"[^/\s:@'\"]{1,64}:(?!pass(?:word)?@|your[-_]|<|\$\{)[^/\s@'\"]{4,128}@[^\s'\"]+"
        ),
        mask_secret=True,
        scan_comments=True,
    ),
    Rule(
        id="GTV-014",
        severity="critical",
        skill="auth-idor-guard",
        title="Insecure JWT verification (none algorithm or signature check disabled)",
        pattern=re.compile(
            r"""(?:algorithms\s*[:=]\s*\[[^\]]*['"]none['"]|verify_signature['"]?\s*[:=]\s*False"""
            r"""|\bjwt\.decode\([^)]*verify\s*=\s*False)"""
        ),
    ),
    Rule(
        id="GTV-015",
        severity="high",
        skill="oauth-otp-guard",
        title="Unsafe OAuth account linking or untrusted host configuration",
        pattern=re.compile(
            r"""(?:allowDangerousEmailAccountLinking\s*:\s*true|\bAUTH_TRUST_HOST\s*=\s*['"]?true\b)"""
        ),
    ),
    Rule(
        id="GTV-016",
        severity="high",
        skill="oauth-otp-guard",
        title="Unvalidated OAuth callback or redirect parameter from request",
        pattern=re.compile(
            r"\b(?:callbackUrl|redirect_uri|returnTo)\s*[:=]\s*(?:req\.query|request\.args|searchParams\.get)\b"
        ),
    ),
    Rule(
        id="GTV-017",
        severity="high",
        skill="frontend-boundary-guard",
        title="postMessage listener without explicit event.origin validation",
        pattern=re.compile(
            r"""window\.addEventListener\s*\(\s*['"]message['"]\s*,(?![\s\S]{0,260}\.origin\b)"""
        ),
        multiline=True,
    ),
    Rule(
        id="GTV-018",
        severity="medium",
        skill="frontend-boundary-guard",
        title="Production browser source maps explicitly enabled",
        pattern=re.compile(r"(?:productionBrowserSourceMaps\s*:\s*true|\bsourcemap\s*:\s*true\b)"),
        file_globs=("next.config.*", "vite.config.*", "nuxt.config.*"),
    ),
    Rule(
        id="GTV-019",
        severity="high",
        skill="pii-data-guard",
        title="Sensitive PII or credential field written to application logs",
        pattern=re.compile(
            r"(?:console\.(?:log|info|debug|warn)|logger\.(?:info|debug|warning|error))\s*\([^)\n]*"
            r"(?:password(?:Hash)?|creditCard|cardNumber|cvv|\bnik\b|\bktp\b|\bssn\b|accessToken|refreshToken)",
            re.IGNORECASE,
        ),
    ),
    Rule(
        id="GTV-020",
        severity="critical",
        skill="api-abuse-guard",
        title="Cloud metadata endpoint reference or unvalidated SSRF fetch",
        pattern=re.compile(
            r"""(?:169\.254\.169\.254|metadata\.google\.internal"""
            r"""|(?:fetch|axios\.get|requests\.get)\s*\(\s*(?:req\.(?:query|body)\.(?:url|target|webhook|endpoint)"""
            r"""|request\.(?:args|json)\[['"](?:url|target)['"]\]))"""
        ),
    ),
    Rule(
        id="GTV-021",
        severity="high",
        skill="realtime-cron-guard",
        title="Cron endpoint handler missing CRON_SECRET or authorization verification",
        pattern=re.compile(
            r"\A(?![\s\S]*(?:CRON_SECRET|authorization|x-cron-secret|verifySignature))"
            r"[\s\S]*?(?P<target>export\s+(?:async\s+)?function\s+(?:GET|POST|handler)|def\s+\w*cron\w*)",
            re.IGNORECASE,
        ),
        multiline=True,
        file_globs=("*cron*.js", "*cron*.ts", "*cron*.py"),
    ),
    Rule(
        id="GTV-022",
        severity="high",
        skill="realtime-cron-guard",
        title="WebSocket or Socket.IO server allows wildcard CORS origin",
        pattern=re.compile(
            r"""(?:new\s+Server\s*\([^)]{0,180}cors\s*:\s*\{[^}]{0,120}origin\s*:\s*['"]\*['"]"""
            r"""|SocketIO\s*\([^)]{0,180}cors_allowed_origins\s*=\s*['"]\*['"])"""
        ),
        multiline=True,
    ),
    Rule(
        id="GTV-023",
        severity="critical",
        skill="payment-webhook-guard",
        title="Client-supplied price or amount forwarded to payment flow",
        pattern=re.compile(
            r"\b(?:amount|unit_amount|gross_amount|price)\s*:\s*"
            r"(?:req\.body|body|payload|request\.json)\.(?:amount|price|total|gross_amount)\b"
        ),
    ),
    Rule(
        id="GTV-024",
        severity="high",
        skill="business-logic-guard",
        title="Non-atomic balance or credit decrement (race condition / TOCTOU risk)",
        pattern=re.compile(
            r"\b(?:balance|credits)\s*=\s*\w+\.(?:balance|credits)\s*-\s*(?:amount|cost|price|qty)\b"
            r"(?![\s\S]{0,200}(?:FOR\s+UPDATE|transaction\.atomic|\$transaction))"
        ),
        multiline=True,
    ),
    Rule(
        id="GTV-025",
        severity="medium",
        skill="comms-abuse-guard",
        title="Unsanitized user input interpolated into email HTML or subject header",
        pattern=re.compile(
            r"(?:html\s*:\s*`[^`]*\$\{(?:req\.body|body|userInput|name|message)"
            r"|subject\s*:\s*`[^`]*\$\{(?:req\.body|body))"
        ),
    ),
    Rule(
        id="GTV-026",
        severity="high",
        skill="prompt-ai-guard",
        title="Untrusted user input interpolated directly into LLM system prompt",
        pattern=re.compile(
            r"""role['"]?\s*:\s*['"]system['"][\s\S]{0,160}?(?:\$\{(?:req\.|user|input|prompt|query)|f['"][^'"]*\{(?:user|req|input|query))"""
        ),
        multiline=True,
    ),
    Rule(
        id="GTV-027",
        severity="critical",
        skill="mcp-agent-guard",
        title="MCP server exposed on 0.0.0.0 or granted unrestricted root filesystem access",
        pattern=re.compile(
            r"""(?:FastMCP\([^)]*host\s*=\s*['"]0\.0\.0\.0['"]"""
            r"""|mcp\.run\([^)]*host\s*=\s*['"]0\.0\.0\.0['"]"""
            r"""|server-filesystem['"]\s*,\s*['"]/['"])"""
        ),
    ),
    Rule(
        id="GTV-028",
        severity="critical",
        skill="upload-file-guard",
        title="Unsafe upload filename path join (traversal) or dangerous SVG/HTML allowlist",
        pattern=re.compile(
            r"""(?:path\.join\s*\([^)]*(?:originalname|filename)"""
            r"""|os\.path\.join\s*\([^)]*\.filename"""
            r"""|ALLOWED_(?:EXT|EXTENSIONS)\s*=\s*[\[\(\{][^\]\)\}]{0,120}['"]\.?(?:svg|html)['"])"""
        ),
    ),
    Rule(
        id="GTV-029",
        severity="high",
        skill="crypto-token-guard",
        title="Weak randomness for token/secret generation or weak hash for passwords",
        pattern=re.compile(
            r"(?:(?:token|secret|otp|api_?key|session|invite|reset)\w*\s*=\s*[^\n]*"
            r"(?:Math\.random\s*\(|random\.(?:randint|choice|choices|random)\s*\()"
            r"|(?:md5|sha1)\s*\([^)]*password)",
            re.IGNORECASE,
        ),
    ),
    Rule(
        id="GTV-030",
        severity="high",
        skill="dep-supplychain-guard",
        title="Wildcard dependency version or suspicious install script download",
        pattern=re.compile(
            r'''(?:"[^"]+"\s*:\s*"(?:\*|latest)"'''
            r'''|"(?:pre|post)install"\s*:\s*"[^"]*(?:curl|wget)[^"]*\|[^"]*(?:sh|bash))'''
        ),
        file_globs=("package.json",),
    ),
    Rule(
        id="GTV-031",
        severity="medium",
        skill="deploy-hardening-guard",
        title="Container hardening issue (:latest tag, USER root, or secret in ENV/ARG)",
        pattern=re.compile(
            r"^\s*(?:FROM\s+\S+:latest\b|USER\s+root\b"
            r"|(?:ARG|ENV)\s+[A-Z0-9_]*(?:SECRET|PASSWORD|API_KEY|TOKEN|PRIVATE_KEY)\s*=)"
        ),
        file_globs=("Dockerfile", "Dockerfile.*", "*.dockerfile"),
    ),
    Rule(
        id="GTV-032",
        severity="critical",
        skill="cicd-pipeline-guard",
        title="GitHub Actions injection, pull_request_target, or write-all permissions",
        pattern=re.compile(
            r"(?:\bpull_request_target\b"
            r"|permissions\s*:\s*write-all\b"
            r"|run\s*:[^\n]*\$\{\{\s*github\.event\.(?:issue|pull_request|comment|discussion|head_commit)\.(?:title|body|head\.ref|message))"
        ),
        multiline=True,
        file_globs=(".github/workflows/*.yml", ".github/workflows/*.yaml"),
    ),
    Rule(
        id="GTV-033",
        severity="high",
        skill="mobile-app-guard",
        title="Insecure mobile token storage or unsafe Android/iOS manifest setting",
        pattern=re.compile(
            r"""(?:AsyncStorage\.setItem\s*\(\s*['"][^'"]*(?:token|jwt|auth|secret|password)"""
            r"""|SharedPreferences[^;\n]*(?:token|jwt|password)"""
            r"""|android:allowBackup\s*=\s*['"]true['"]"""
            r"""|android:usesCleartextTraffic\s*=\s*['"]true['"]"""
            r"""|<key>NSAllowsArbitraryLoads</key>\s*<true\s*/>)""",
            re.IGNORECASE,
        ),
        multiline=True,
        file_globs=("*.js", "*.ts", "*.tsx", "*.dart", "*AndroidManifest.xml", "*Info.plist"),
    ),
    Rule(
        id="GTV-034",
        severity="high",
        skill="graphql-trpc-guard",
        title="GraphQL introspection or interactive playground hardcoded enabled",
        pattern=re.compile(
            r"\b(?:introspection\s*:\s*true|graphiql\s*:\s*true|playground\s*:\s*true)\b"  # gtv-ignore
        ),
    ),
    Rule(
        id="GTV-035",
        severity="critical",
        skill="serverless-edge-guard",
        title="Serverless or Edge function authentication explicitly disabled",
        pattern=re.compile(
            r"""(?:\bverify_jwt\s*=\s*false\b|\bAuthType\s*[:=]\s*['"]?NONE['"]?\b)""",
            re.IGNORECASE,
        ),
        file_globs=("*config.toml", "wrangler.toml", "*.yml", "*.yaml", "*.tf"),
    ),
    Rule(
        id="GTV-036",
        severity="critical",
        skill="browser-extension-guard",
        title="Insecure Electron webPreferences or overly broad Chrome extension manifest",
        pattern=re.compile(
            r'''(?:\bnodeIntegration\s*:\s*true\b|\bcontextIsolation\s*:\s*false\b'''  # gtv-ignore
            r'''|\bwebSecurity\s*:\s*false\b'''  # gtv-ignore
            r'''|"content_security_policy"[^\n]*unsafe-eval'''
            r'''|"(?:host_)?permissions"[\s\S]{0,120}"<all_urls>")'''
        ),
        multiline=True,
        file_globs=("*.js", "*.ts", "*.tsx", "manifest.json"),
    ),
    Rule(
        id="GTV-037",
        severity="critical",
        skill="deserialization-xml-guard",
        title="Unsafe deserialization (pickle, yaml.load, torch.load, unserialize) or XXE",
        pattern=re.compile(
            r"(?:\bpickle\.loads?\s*\("  # gtv-ignore
            r"|\byaml\.load\s*\((?![^)\n]*SafeLoader)[^)\n]*\)"
            r"|\btorch\.load\s*\((?![^)\n]*weights_only\s*=\s*True)[^)\n]*\)"
            r"|\bunserialize\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)"
            r"|\bresolve_entities\s*=\s*True\b)"  # gtv-ignore
        ),
    ),
    Rule(
        id="GTV-038",
        severity="critical",
        skill="db-migration-backup-guard",
        title="Destructive database migration or schema reset flag in code/scripts",
        pattern=re.compile(
            r"(?:\.sync\s*\(\s*\{\s*force\s*:\s*true\s*\}"  # gtv-ignore
            r"|prisma\s+db\s+push[^\n]*--force-reset"
            r"|\.metadata\.drop_all\s*\("  # gtv-ignore
            r"|artisan\s+migrate:fresh\b)"
        ),
    ),
    Rule(
        id="GTV-039",
        severity="high",
        skill="cache-cdn-guard",
        title="Public or shared CDN Cache-Control set alongside authenticated user/session context",
        pattern=re.compile(
            r"""(?:setHeader\s*\(\s*['"]Cache-Control['"]\s*,\s*['"][^'"]*(?:public|s-maxage)[^'"]*['"]"""
            r"""[\s\S]{0,200}?(?:req\.user|session\.user|getServerSession|Authorization)"""
            r"""|(?:req\.user|session\.user|getServerSession)[\s\S]{0,200}?"""
            r"""setHeader\s*\(\s*['"]Cache-Control['"]\s*,\s*['"][^'"]*(?:public|s-maxage)[^'"]*['"])""",
            re.IGNORECASE,
        ),
        multiline=True,
    ),
    Rule(
        id="GTV-040",
        severity="high",
        skill="regex-dos-guard",
        title="User-controlled dynamic RegExp or nested-quantifier ReDoS pattern",
        pattern=re.compile(
            r"(?:new\s+RegExp\s*\(\s*(?:req\.(?:query|body|params)|request\.)"
            r"|re\.compile\s*\(\s*request\."
            r"|/(?:[^/\n]*)\([^)/\n]*[+*][^)/\n]*\)[+*]/)"
        ),
    ),
    Rule(
        id="GTV-041",
        severity="high",
        skill="pdf-export-guard",
        title="Untrusted HTML or URL passed to headless PDF/browser renderer (SSRF/LFI risk)",
        pattern=re.compile(
            r"(?:page\.setContent\s*\(\s*(?:`[^`]*\$\{(?:req\.|body|user)|req\.(?:body|query))"
            r"|page\.goto\s*\(\s*req\.(?:query|body)"
            r"|weasyprint\.HTML\s*\(\s*string\s*=\s*f['\"])"
        ),
    ),
    Rule(
        id="GTV-042",
        severity="high",
        skill="webhook-outbound-guard",
        title="Outbound webhook dispatched without timeout/abort or webhook secret leaked in response",
        pattern=re.compile(
            r"(?:(?:fetch|axios\.post|requests\.post)\s*\(\s*"
            r"(?:webhook\.url|webhookUrl|subscriber\.webhookUrl|targetWebhook)\b"
            r"(?![\s\S]{0,160}(?:signal|timeout|AbortSignal))"
            r"|res\.json\s*\([^)\n]*webhook\.secret\b)"
        ),
        multiline=True,
    ),
    Rule(
        id="GTV-043",
        severity="medium",
        skill="audit-observability-guard",
        title="Authorization header logged or silent empty catch block around auth/verification",
        pattern=re.compile(
            r"""(?:(?:console\.(?:log|info|debug)|logger\.(?:info|debug))\s*\([^)\n]*"""
            r"""(?:headers\.authorization|headers\[['"]authorization['"]\])"""
            r"""|(?:verify|auth|signature|jwt)[^\n]{0,100}\n\s*\}\s*catch\s*(?:\([^)]*\))?\s*\{\s*\})""",
            re.IGNORECASE,
        ),
        multiline=True,
    ),
]


def _is_env_example(name: str) -> bool:
    return any(name.endswith(sfx) for sfx in ENV_EXAMPLE_SUFFIXES)


def _should_scan(path: Path) -> bool:
    name = path.name
    if _is_env_example(name):
        return False
    if name == "Dockerfile" or name.startswith("Dockerfile.") or name.endswith(".dockerfile"):
        return True
    if name == ".env" or name.startswith(".env."):
        return True
    return path.suffix.lower() in SCAN_EXTS


def _matches_file_globs(rel_posix: str, name: str, globs: tuple[str, ...]) -> bool:
    if not globs:
        return True
    for g in globs:
        if "/" in g:
            if fnmatch.fnmatch(rel_posix, g) or fnmatch.fnmatch(rel_posix, f"*/{g}"):
                return True
        elif fnmatch.fnmatch(name, g) or fnmatch.fnmatch(rel_posix, g):
            return True
    return False


def _is_excluded(rel_posix: str, exclude_patterns: list[str]) -> bool:
    for pat in exclude_patterns:
        norm = pat.strip().strip("/")
        if not norm:
            continue
        if (
            fnmatch.fnmatch(rel_posix, norm)
            or fnmatch.fnmatch(rel_posix, f"{norm}/*")
            or fnmatch.fnmatch(rel_posix, f"*/{norm}")
            or fnmatch.fnmatch(rel_posix, f"*/{norm}/*")
            or rel_posix == norm
            or rel_posix.startswith(f"{norm}/")
        ):
            return True
    return False


def _load_gtvignore(root: Path) -> list[str]:
    if not root.is_dir():
        return []
    ignore_file = root / ".gtvignore"
    if not ignore_file.is_file():
        return []
    patterns: list[str] = []
    for raw in ignore_file.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            patterns.append(line)
    return patterns


def _is_comment_line(line: str, suffix: str, name: str) -> bool:
    stripped = line.lstrip()
    if not stripped:
        return False
    hash_comment_exts = (".py", ".sh", ".rb", ".yml", ".yaml", ".toml", ".env")
    if suffix in hash_comment_exts or name.startswith(("Dockerfile", ".env")):
        return stripped.startswith("#") and not stripped.startswith("#!")
    if suffix in (".sql",):
        return stripped.startswith("--")
    if suffix in (".html", ".xml", ".plist"):
        return stripped.startswith("<!--")
    return stripped.startswith(("//", "/*", "* "))


def _is_line_ignored(line: str, rule_id: str) -> bool:
    m = IGNORE_RE.search(line)
    if not m:
        return False
    specific = m.group(1)
    if not specific:
        return True
    ignored_ids = {tok.strip().upper() for tok in specific.split(",") if tok.strip()}
    return rule_id.upper() in ignored_ids


def _mask_snippet(line: str, rule: Rule) -> str:
    text = line.strip()
    if rule.mask_secret:
        text = rule.pattern.sub(lambda m: m.group(0)[:4] + "****[REDACTED]", text)
    return text[:140]


def scan_path(
    root: Path,
    exclude: list[str] | None = None,
    skills: set[str] | None = None,
) -> list[Finding]:
    exclude_patterns = _load_gtvignore(root) + list(exclude or [])
    active_rules = [r for r in RULES if not skills or r.skill in skills]
    findings: list[Finding] = []

    if root.is_file():
        files = [root]
    else:
        files = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for fn in filenames:
                p = Path(dirpath) / fn
                if _should_scan(p):
                    files.append(p)

    for file_path in sorted(files):
        rel_posix = (
            str(file_path.relative_to(root)).replace("\\", "/") if root.is_dir() else file_path.name
        )
        if _is_excluded(rel_posix, exclude_patterns):
            continue
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        lines = content.splitlines()
        suffix = file_path.suffix.lower()
        name = file_path.name
        seen: set[tuple[str, int]] = set()

        for rule in active_rules:
            if not _matches_file_globs(rel_posix, name, rule.file_globs):
                continue

            if rule.multiline:
                for match in rule.pattern.finditer(content):
                    pos = match.start("target") if "target" in match.re.groupindex else match.start()
                    lineno = content.count("\n", 0, pos) + 1
                    line_text = lines[lineno - 1] if lineno <= len(lines) else ""
                    if _is_line_ignored(line_text, rule.id):
                        continue
                    if not rule.scan_comments and _is_comment_line(line_text, suffix, name):
                        continue
                    key = (rule.id, lineno)
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append(
                        Finding(
                            rule_id=rule.id,
                            severity=rule.severity,
                            skill=rule.skill,
                            title=rule.title,
                            file=rel_posix,
                            line=lineno,
                            snippet=_mask_snippet(line_text, rule),
                        )
                    )
            else:
                for lineno, line_text in enumerate(lines, start=1):
                    if _is_line_ignored(line_text, rule.id):
                        continue
                    if not rule.scan_comments and _is_comment_line(line_text, suffix, name):
                        continue
                    if rule.pattern.search(line_text):
                        key = (rule.id, lineno)
                        if key in seen:
                            continue
                        seen.add(key)
                        findings.append(
                            Finding(
                                rule_id=rule.id,
                                severity=rule.severity,
                                skill=rule.skill,
                                title=rule.title,
                                file=rel_posix,
                                line=lineno,
                                snippet=_mask_snippet(line_text, rule),
                            )
                        )

    findings.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], f.file, f.line, f.rule_id))
    return findings


def to_sarif(findings: list[Finding]) -> dict[str, object]:
    rules_meta = [
        {
            "id": r.id,
            "name": r.id,
            "shortDescription": {"text": r.title},
            "defaultConfiguration": {"level": SARIF_LEVEL[r.severity]},
            "properties": {"skill": r.skill, "severity": r.severity},
        }
        for r in RULES
    ]
    results = [
        {
            "ruleId": f.rule_id,
            "level": SARIF_LEVEL[f.severity],
            "message": {"text": f"{f.title} ({f.skill}): {f.snippet}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.file},
                        "region": {"startLine": f.line},
                    }
                }
            ],
        }
        for f in findings
    ]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Guard the Vibe",
                        "version": VERSION,
                        "informationUri": "https://github.com/filan20/Guard-The-Vibe",
                        "rules": rules_meta,
                    }
                },
                "results": results,
            }
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="gtv-scan",
        description="Guard the Vibe v2.0 zero-dependency static security pre-scanner",
    )
    parser.add_argument("target", nargs="?", default=".", help="Directory or file to scan")
    parser.add_argument(
        "--format",
        choices=["text", "json", "sarif"],
        default="text",
        help="Output format (default: text)",
    )
    parser.add_argument("--json", action="store_true", help="Alias for --format json")
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="Exclude file or directory glob pattern (repeatable)",
    )
    parser.add_argument(
        "--skill",
        action="append",
        default=[],
        help="Limit scan to rules mapped to specific skill name(s) (repeatable)",
    )
    parser.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low"],
        default=None,
        help="Exit non-zero if any finding meets or exceeds this severity",
    )
    parser.add_argument("--version", action="version", version=f"guard-the-vibe {VERSION}")
    args = parser.parse_args(argv)

    target = Path(args.target).resolve()
    if not target.exists():
        print(f"Error: path not found: {target}", file=sys.stderr)
        return 2

    output_format = "json" if args.json else args.format
    selected_skills = set(args.skill) if args.skill else None
    findings = scan_path(target, exclude=args.exclude, skills=selected_skills)

    if output_format == "json":
        print(json.dumps([asdict(f) for f in findings], indent=2))
    elif output_format == "sarif":
        print(json.dumps(to_sarif(findings), indent=2))
    else:
        if not findings:
            print("Guard the Vibe quick scan: 0 issues found.")
        else:
            print(f"Guard the Vibe quick scan: {len(findings)} potential issue(s) found:\n")
            for f in findings:
                print(
                    f"[{f.severity.upper():<8}] {f.rule_id} ({f.skill}) "
                    f"{f.file}:{f.line} - {f.title}"
                )
                print(f"           {f.snippet}")

    if args.fail_on:
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[f.severity] >= threshold for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
