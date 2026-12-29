import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import quick_scan  # noqa: E402

EXPECTED_SKILLS = {
    "vibe-security-audit",
    "secrets-shield",
    "auth-idor-guard",
    "oauth-otp-guard",
    "injection-xss-guard",
    "frontend-boundary-guard",
    "pii-data-guard",
    "api-abuse-guard",
    "graphql-trpc-guard",
    "realtime-cron-guard",
    "payment-webhook-guard",
    "business-logic-guard",
    "webhook-outbound-guard",
    "comms-abuse-guard",
    "prompt-ai-guard",
    "mcp-agent-guard",
    "upload-file-guard",
    "pdf-export-guard",
    "crypto-token-guard",
    "deserialization-xml-guard",
    "regex-dos-guard",
    "cache-cdn-guard",
    "db-migration-backup-guard",
    "audit-observability-guard",
    "dep-supplychain-guard",
    "deploy-hardening-guard",
    "serverless-edge-guard",
    "cicd-pipeline-guard",
    "browser-extension-guard",
    "mobile-app-guard",
}

REQUIRED_DOMAIN_SECTIONS = (
    "## When to Activate",
    "## Mandatory Checks",
    "## Mapped Scanner Rules",
    "## Verification Checklist",
)


def test_all_30_skills_have_valid_frontmatter_and_template():
    skills_dir = ROOT / "skills"
    skill_files = sorted(skills_dir.glob("*/SKILL.md"))
    found_names = {sf.parent.name for sf in skill_files}
    assert found_names == EXPECTED_SKILLS
    assert len(skill_files) == 30

    for sf in skill_files:
        text = sf.read_text(encoding="utf-8")
        assert text.startswith("---\n"), f"{sf} missing YAML frontmatter start"
        parts = text.split("---", 2)
        assert len(parts) == 3, f"{sf} malformed YAML frontmatter"
        frontmatter = parts[1]
        skill_name = sf.parent.name
        assert f"name: {skill_name}" in frontmatter, f"{sf} name must match folder"
        assert "description:" in frontmatter, f"{sf} missing description"

        if skill_name != "vibe-security-audit":
            for section in REQUIRED_DOMAIN_SECTIONS:
                assert section in text, f"{skill_name} missing required section: {section}"


def test_every_domain_skill_maps_to_real_scanner_rules_and_vice_versa():
    rule_by_id = {r.id: r for r in quick_scan.RULES}
    assert len(rule_by_id) == 43

    domain_skills = EXPECTED_SKILLS - {"vibe-security-audit"}
    skills_with_rules = {r.skill for r in quick_scan.RULES}
    assert skills_with_rules == domain_skills

    for skill_name in sorted(domain_skills):
        text = (ROOT / "skills" / skill_name / "SKILL.md").read_text(encoding="utf-8")
        referenced_ids = set(re.findall(r"\bGTV-\d{3}\b", text))
        expected_ids = {r.id for r in quick_scan.RULES if r.skill == skill_name}
        assert referenced_ids == expected_ids, (
            f"{skill_name} SKILL.md references {referenced_ids}, expected {expected_ids}"
        )


def test_orchestrator_bundles_canonical_scanner():
    bundled = ROOT / "skills" / "vibe-security-audit" / "scripts" / "quick_scan.py"
    assert bundled.is_file()
