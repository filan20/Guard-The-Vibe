---
name: dep-supplychain-guard
description: Audit dependencies for AI-hallucinated packages (slopsquatting), typosquatting, wildcard versions, missing lockfiles, malicious install scripts, CDN SRI and known CVEs.
---

# Dependency & Supply-Chain Guard

AI coding assistants occasionally invent plausible-sounding package names that attackers register with malware (*slopsquatting*), or leave behind unpinned dependencies and abandoned packages.

## When to Activate
- Always active during `vibe-security-audit`.
- Any repository containing `package.json`, `requirements*.txt`, `pyproject.toml`, `Cargo.toml`, `go.mod`, `composer.json`, or CDN `<script>` tags.

## Mandatory Checks

### 1. Slopsquatting & Typosquatting Verification
Inspect every newly added dependency across manifests:
- Verify the package exists, is legitimate, and has real maintenance history on npm / PyPI / crates.io / Packagist.
- Watch for subtle typosquatting (`reqeusts`, `python-dateutils`, `lodsh`, `colors-js`) and prune unused packages left over from AI experiments.

### 2. Lockfiles & Version Pinning
- Commit lockfiles (`package-lock.json`, `pnpm-lock.yaml`, `uv.lock`, `poetry.lock`, `Cargo.lock`, `composer.lock`) to Git for reproducible builds.
- Flag wildcard or floating versions (`"*"`, `"latest"`) in production manifests:
  - **Vulnerable:** `"axios": "latest"`
  - **Secure:** `"axios": "^1.7.9"` backed by a committed lockfile.

### 3. Malicious Lifecycle Scripts, CDN SRI & CVE Audits
- Audit `preinstall` / `postinstall` scripts in `package.json` (and third-party packages) for shell downloads (`curl | sh`, `wget | bash`) or obfuscated payloads.
- For third-party browser CDN `<script>` / `<link>` tags, require Subresource Integrity (`integrity="sha384-..." crossorigin="anonymous"`).
- Run native vulnerability audits when available: `npm audit --omit=dev` / `pnpm audit`, `pip-audit`, `cargo audit`, or `composer audit`.

## Mapped Scanner Rules
- `GTV-030` (`HIGH`): Wildcard dependency version (`*` / `latest`) or suspicious `preinstall`/`postinstall` download script in `package.json`

## Verification Checklist
- [ ] Every newly introduced package is verified legitimate (no slopsquatting/typosquatting)
- [ ] Lockfiles are committed and zero `"*"` or `"latest"` versions exist in manifests
- [ ] Native CVE audit and `postinstall` script review completed with no unaddressed critical findings
