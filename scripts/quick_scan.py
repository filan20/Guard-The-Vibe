#!/usr/bin/env python3
"""Backward-compatible wrapper for the bundled Guard the Vibe scanner.

The canonical zero-dependency scanner lives inside:
`skills/vibe-security-audit/scripts/quick_scan.py`
so global skill installations remain self-contained.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

_CANONICAL_PATH = (
    Path(__file__).resolve().parent.parent
    / "skills"
    / "vibe-security-audit"
    / "scripts"
    / "quick_scan.py"
)

_spec = importlib.util.spec_from_file_location("_gtv_quick_scan", _CANONICAL_PATH)
assert _spec is not None and _spec.loader is not None
_mod = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = _mod
_spec.loader.exec_module(_mod)

VERSION = _mod.VERSION
RULES = _mod.RULES
Rule = _mod.Rule
Finding = _mod.Finding
SEVERITY_ORDER = _mod.SEVERITY_ORDER
scan_path = _mod.scan_path
to_sarif = _mod.to_sarif
main = _mod.main


if __name__ == "__main__":
    raise SystemExit(main())
