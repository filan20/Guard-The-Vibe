#!/usr/bin/env python3
"""Zero-dependency static pre-scanner for Guard the Vibe.

Quickly flags common vibe-coding security issues (leaked secrets, client-exposed
private env vars, open Firebase rules, raw SQL interpolation, unsafe HTML sinks,
shell=True, CORS wildcards and debug mode) with masked snippets.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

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
    "vendor",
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
    ".sql",
    ".env",
    ".toml",
    ".yaml",
    ".yml",
    ".json",
    ".rules",
    ".html",
    ".sh",
}

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1}


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str
    skill: str
    title: str
    pattern: re.Pattern[str]
    mask_secret: bool = False


@dataclass
class Finding:
    rule_id: str
    severity: str
    skill: str
    title: str
    file: str
    line: int
    snippet: str


RULES: list[Rule] = [
    Rule(
        id="GTV-001",
        severity="critical",
        skill="secrets-shield",
        title="Possible hardcoded API key or token",
        pattern=re.compile(
            r"""(sk-(?:proj-|ant-|live_)?[A-Za-z0-9_\-]{20,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|AIza[0-9A-Za-z_\-]{30,})"""
        ),
        mask_secret=True,
    ),
    Rule(
        id="GTV-002",
        severity="critical",
        skill="secrets-shield",
        title="Private key material committed in source",
        pattern=re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        mask_secret=True,
    ),
    Rule(
        id="GTV-003",
        severity="critical",
        skill="secrets-shield",
        title="Private secret exposed via frontend public env prefix",
        pattern=re.compile(
            r"\b(?:NEXT_PUBLIC|VITE|REACT_APP|NUXT_PUBLIC|EXPO_PUBLIC)_[A-Z0-9_]*(?:SECRET|SERVICE_ROLE|PRIVATE_KEY|DATABASE_URL|ADMIN_KEY)[A-Z0-9_]*\b"
        ),
    ),
    Rule(
        id="GTV-004",
        severity="critical",
        skill="auth-idor-guard",
        title="Firebase open test-mode security rule",
        pattern=re.compile(r"allow\s+read\s*,\s*write\s*:\s*if\s+true\b", re.IGNORECASE),
    ),
    Rule(
        id="GTV-005",
        severity="critical",
        skill="auth-idor-guard",
        title="Hardcoded fallback JWT or app secret",
        pattern=re.compile(
            r"""(?:JWT_SECRET|AUTH_SECRET)\s*\|\|\s*['"][^'"]{3,}['"]"""
        ),
    ),
    Rule(
        id="GTV-006",
        severity="critical",
        skill="injection-xss-guard",
        title="Potential SQL injection via string interpolation",
        pattern=re.compile(
            r"""(?:f['"]\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^'"]*\{|`\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{)""",
            re.IGNORECASE,
        ),
    ),
    Rule(
        id="GTV-007",
        severity="critical",
        skill="injection-xss-guard",
        title="OS shell execution enabled (command injection risk)",
        pattern=re.compile(r"(?:subprocess\.\w+\([^)]*shell\s*=\s*True|child_process\.exec\s*\()"),
    ),
    Rule(
        id="GTV-008",
        severity="high",
        skill="injection-xss-guard",
        title="Dynamic code execution via eval or new Function",
        pattern=re.compile(r"\b(?:eval\s*\(|new\s+Function\s*\()"),
    ),
    Rule(
        id="GTV-009",
        severity="high",
        skill="injection-xss-guard",
        title="Unsafe raw HTML sink (XSS risk)",
        pattern=re.compile(r"\b(?:dangerouslySetInnerHTML|v-html\s*=|\.innerHTML\s*=|mark_safe\s*\()"),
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
        pattern=re.compile(r"^\s*(?:DEBUG\s*=\s*True|APP_DEBUG\s*=\s*true)\b"),
    ),
    Rule(
        id="GTV-012",
        severity="medium",
        skill="deploy-hardening-guard",
        title="TLS certificate verification disabled",
        pattern=re.compile(r"\b(?:verify\s*=\s*False|rejectUnauthorized\s*:\s*false)\b"),
    ),
]


def _should_scan(path: Path) -> bool:
    name = path.name
    if name in ("Dockerfile", ".env", ".env.local", ".env.production"):
        return True
    if name.startswith(".env.") and not name.endswith(".example"):
        return True
    return path.suffix.lower() in SCAN_EXTS


def _mask_snippet(line: str, rule: Rule) -> str:
    text = line.strip()
    if rule.mask_secret:
        text = rule.pattern.sub(lambda m: m.group(0)[:4] + "****[REDACTED]", text)
    return text[:140]


def scan_path(root: Path) -> list[Finding]:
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
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        rel = str(file_path.relative_to(root)) if root.is_dir() else file_path.name
        for lineno, line in enumerate(content.splitlines(), start=1):
            for rule in RULES:
                if rule.pattern.search(line):
                    findings.append(
                        Finding(
                            rule_id=rule.id,
                            severity=rule.severity,
                            skill=rule.skill,
                            title=rule.title,
                            file=rel.replace("\\", "/"),
                            line=lineno,
                            snippet=_mask_snippet(line, rule),
                        )
                    )

    findings.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], f.file, f.line))
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="Guard the Vibe quick static security pre-scanner")
    parser.add_argument("target", nargs="?", default=".", help="Directory or file to scan")
    parser.add_argument("--json", action="store_true", help="Output findings as JSON")
    parser.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low"],
        default=None,
        help="Exit non-zero if any finding meets or exceeds this severity",
    )
    args = parser.parse_args()

    target = Path(args.target).resolve()
    if not target.exists():
        print(f"Error: path not found: {target}", file=sys.stderr)
        return 2

    findings = scan_path(target)

    if args.json:
        print(json.dumps([asdict(f) for f in findings], indent=2))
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
