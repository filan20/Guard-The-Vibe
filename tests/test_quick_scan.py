import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import quick_scan  # noqa: E402


def test_all_skills_have_valid_frontmatter():
    skills_dir = ROOT / "skills"
    skill_files = sorted(skills_dir.glob("*/SKILL.md"))
    assert len(skill_files) == 10

    for sf in skill_files:
        text = sf.read_text(encoding="utf-8")
        assert text.startswith("---\n"), f"{sf} missing YAML frontmatter start"
        parts = text.split("---", 2)
        assert len(parts) == 3, f"{sf} malformed YAML frontmatter"
        frontmatter = parts[1]
        assert f"name: {sf.parent.name}" in frontmatter, f"{sf} name must match folder"
        assert "description:" in frontmatter, f"{sf} missing description"


def test_quick_scan_detects_vibe_coding_vulnerabilities_and_masks_secrets():
    sample_dir = ROOT / "examples" / "vulnerable-vibe-app"
    findings = quick_scan.scan_path(sample_dir)
    rule_ids = {f.rule_id for f in findings}

    assert "GTV-001" in rule_ids  # Hardcoded API key
    assert "GTV-003" in rule_ids  # NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY
    assert "GTV-004" in rule_ids  # Firebase open rules
    assert "GTV-005" in rule_ids  # Hardcoded JWT fallback
    assert "GTV-006" in rule_ids  # Raw SQL interpolation
    assert "GTV-009" in rule_ids  # innerHTML XSS
    assert "GTV-010" in rule_ids  # CORS wildcard

    # Ensure raw secret value is masked in output snippet
    secret_finding = next(f for f in findings if f.rule_id == "GTV-001")
    assert "fakeDemoKey" not in secret_finding.snippet
    assert "[REDACTED]" in secret_finding.snippet
