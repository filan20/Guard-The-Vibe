import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import quick_scan  # noqa: E402


def test_vulnerable_vibe_app_triggers_all_43_rules():
    sample_dir = ROOT / "examples" / "vulnerable-vibe-app"
    findings = quick_scan.scan_path(sample_dir)
    detected_ids = {f.rule_id for f in findings}
    all_rule_ids = {r.id for r in quick_scan.RULES}

    missing = sorted(all_rule_ids - detected_ids)
    assert not missing, f"Rules not triggered by examples/vulnerable-vibe-app: {missing}"


def test_secret_findings_are_redacted(tmp_path: Path):
    sample_dir = ROOT / "examples" / "vulnerable-vibe-app"
    findings = quick_scan.scan_path(sample_dir)

    gtv001 = [f for f in findings if f.rule_id == "GTV-001"]
    assert len(gtv001) >= 2  # OpenAI sk-proj-, Midtrans SB-Mid-server-
    for f in gtv001:
        assert "[REDACTED]" in f.snippet
        assert "fakeDemoKey" not in f.snippet
        assert "fakeMidtransKey" not in f.snippet

    # Verify Stripe sk_live_ detection and redaction dynamically (avoids GitHub push protection on fixtures)
    stripe_demo = "sk_" + "live_" + "fakeStripeKey1234567890abcd"
    (tmp_path / "billing.js").write_text(f'const key = "{stripe_demo}";\n', encoding="utf-8")
    stripe_findings = quick_scan.scan_path(tmp_path)
    assert any(f.rule_id == "GTV-001" and "[REDACTED]" in f.snippet for f in stripe_findings)
    assert all("fakeStripeKey" not in f.snippet for f in stripe_findings)

    gtv013 = [f for f in findings if f.rule_id == "GTV-013"]
    assert gtv013
    assert "SuperSecretDb99" not in gtv013[0].snippet
    assert "[REDACTED]" in gtv013[0].snippet


def test_clean_vibe_app_produces_zero_findings():
    clean_dir = ROOT / "examples" / "clean-vibe-app"
    findings = quick_scan.scan_path(clean_dir)
    assert findings == [], f"Unexpected false positives in clean-vibe-app: {findings}"


def test_self_scan_excluding_examples_has_zero_findings():
    findings = quick_scan.scan_path(ROOT, exclude=["examples", "tests"])
    assert findings == [], f"Unexpected self-scan findings: {findings}"


def test_inline_ignore_and_gtvignore(tmp_path: Path):
    (tmp_path / ".gtvignore").write_text("ignored_dir\n", encoding="utf-8")
    (tmp_path / "ignored_dir").mkdir()
    (tmp_path / "ignored_dir" / "bad.js").write_text("eval(x);\n", encoding="utf-8")

    (tmp_path / "keep.js").write_text(
        "el.innerHTML = x; // gtv-ignore: GTV-009\n"
        "eval(y); // gtv-ignore: GTV-009\n",
        encoding="utf-8",
    )

    findings = quick_scan.scan_path(tmp_path)
    assert len(findings) == 1
    assert findings[0].file == "keep.js"
    assert findings[0].rule_id == "GTV-008"


def test_debug_lowercase_and_supabase_rls_rules(tmp_path: Path):
    (tmp_path / ".env").write_text("DEBUG=true\n", encoding="utf-8")
    (tmp_path / "policy.sql").write_text(
        'CREATE POLICY "open_all" ON public.users FOR SELECT USING (true);\n',
        encoding="utf-8",
    )
    findings = quick_scan.scan_path(tmp_path)
    ids = {f.rule_id for f in findings}
    assert "GTV-011" in ids
    assert "GTV-004" in ids
