---
name: dep-supplychain-guard
description: Audit dependencies for AI-hallucinated packages (slopsquatting), typosquatting, unpinned versions, missing lockfiles and known CVEs.
---

# Dependency & Supply-Chain Guard

AI coding assistants occasionally invent plausible-sounding package names that do not exist, and attackers register those exact names with malware (*slopsquatting*).

## Mandatory Checks

### 1. Verify Every Newly Added Package
Inspect `package.json`, `requirements.txt`, `pyproject.toml`, `Cargo.toml` and `go.mod`:
- Confirm every package is legitimate, well-known and actively maintained on npm / PyPI / crates.io.
- Watch out for subtle typosquatting (e.g. `reqeusts`, `python-dateutils`, `lodsh`, `colors-js`).
- Remove unused packages left behind from abandoned AI experiments.

### 2. Lockfiles & Version Pinning
- Ensure lockfiles (`package-lock.json`, `pnpm-lock.yaml`, `uv.lock`, `poetry.lock`, `Cargo.lock`) are committed to Git for reproducible builds.
- Flag wildcard versions (`*`, `latest`) in production manifests.

### 3. Vulnerability & Script Audit
Run the native ecosystem audit tool when available:
- Node.js: `npm audit --omit=dev` (or `pnpm audit`)
- Python: `pip-audit`
- Rust: `cargo audit`
- Review any third-party `postinstall` scripts in `package.json` for suspicious shell downloads (`curl | sh`).
