import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import quick_scan  # noqa: E402


def test_cli_json_and_fail_on_exit_codes(capsys):
    vuln_dir = str(ROOT / "examples" / "vulnerable-vibe-app")
    rc = quick_scan.main([vuln_dir, "--json", "--fail-on", "critical"])
    assert rc == 1
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert isinstance(payload, list)
    assert any(item["rule_id"] == "GTV-001" for item in payload)


def test_cli_sarif_output_is_valid_sarif_210(capsys):
    vuln_dir = str(ROOT / "examples" / "vulnerable-vibe-app")
    rc = quick_scan.main([vuln_dir, "--format", "sarif"])
    assert rc == 0
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "Guard the Vibe"
    assert len(run["tool"]["driver"]["rules"]) == 43
    assert len(run["results"]) >= 43


def test_cli_skill_filter_and_missing_path(capsys):
    vuln_dir = str(ROOT / "examples" / "vulnerable-vibe-app")
    rc = quick_scan.main([vuln_dir, "--json", "--skill", "cicd-pipeline-guard"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload
    assert all(item["skill"] == "cicd-pipeline-guard" for item in payload)

    rc_missing = quick_scan.main([str(ROOT / "does-not-exist-xyz")])
    assert rc_missing == 2


def test_installers_exist_and_reference_all_7_targets():
    sh_text = (ROOT / "install.sh").read_text(encoding="utf-8")
    ps_text = (ROOT / "install.ps1").read_text(encoding="utf-8")

    for target in ("claude", "cursor", "antigravity", "codex", "gemini", "copilot", "project"):
        assert target in sh_text, f"install.sh missing target {target}"
        assert target in ps_text, f"install.ps1 missing target {target}"

    for pack in ("all", "core", "web", "ai", "mobile", "desktop"):
        assert pack in sh_text, f"install.sh missing pack {pack}"
        assert pack in ps_text, f"install.ps1 missing pack {pack}"
