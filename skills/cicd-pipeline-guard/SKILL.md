---
name: cicd-pipeline-guard
description: Audit GitHub Actions workflows, CI/CD deploy scripts and IaC configs against script injection, pull_request_target compromise, unpinned actions, excessive permissions and insecure deploy patterns.
---

# CI/CD Pipeline & IaC Guard

Developers often ask AI assistants to generate `.github/workflows/*.yml`, VPS deploy scripts, or Terraform/Cloudflare configs. Small mistakes in CI pipelines can hand attackers full repository write access and production secrets on a single pull request.

## When to Activate
- Repositories containing `.github/workflows/*.yml`, `.gitlab-ci.yml`, `*.tf`, `wrangler.toml`, `fly.toml`, or deployment shell scripts.

## Mandatory Checks

### 1. Prevent GitHub Actions Script Injection
Never interpolate attacker-controlled context fields (`github.event.issue.title`, `github.event.pull_request.body`, `github.event.comment.body`, `github.head_ref`) directly inside a `run:` shell block:
- **Vulnerable:** `run: echo "PR: ${{ github.event.pull_request.title }}"`
- **Secure:** Pass untrusted values through an `env:` variable (`TITLE: ${{ github.event.pull_request.title }}`) and quote `"$TITLE"` safely in the shell script.

### 2. Ban Unsafe `pull_request_target` + Untrusted Checkout
- Never use `on: pull_request_target` combined with `actions/checkout` checking out `github.event.pull_request.head.sha` (executes untrusted PR code with repository write token and secrets). Use `on: pull_request` for tests/builds.

### 3. Least-Privilege Permissions & Action Pinning
- Set top-level `permissions: read-all` or `permissions: {}` and grant write scopes only on the specific job that needs them—never use `permissions: write-all`.
- Pin third-party GitHub Actions to full 40-character commit SHAs (`uses: owner/action@<40-char-sha> # v2`) for security-critical release/deploy pipelines.

### 4. Deploy Script & Cloud IaC Hygiene
- Avoid unverified `curl ... | bash` pipes and `ssh -o StrictHostKeyChecking=no` in production deployment scripts.
- Audit Terraform/Pulumi/Cloudflare configs to ensure S3/R2 buckets are private by default and IAM policies never use `"Action": "*"` on `"Resource": "*"`.

## Mapped Scanner Rules
- `GTV-032` (`CRITICAL`): GitHub Actions `pull_request_target`, `permissions: write-all`, or unsafe `${{ github.event.* }}` interpolation inside `run:`

## Verification Checklist
- [ ] Zero workflows interpolate untrusted `github.event.*` fields directly inside `run:` blocks
- [ ] No workflow combines `pull_request_target` with untrusted PR checkout or uses `permissions: write-all`
- [ ] Production deploy workflows use minimal scoped `permissions`, pinned actions, and private cloud storage/IAM policies
