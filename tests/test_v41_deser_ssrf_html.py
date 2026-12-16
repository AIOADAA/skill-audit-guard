"""Tests for v4.1.0 unsafe deserialization, internal SSRF, 62 built-in rules, and HTML 2.0 executive report."""
from __future__ import annotations

from pathlib import Path

import skill_audit_guard as sag

MIT_LICENSE = (Path(__file__).resolve().parents[1] / "LICENSE").read_text(encoding="utf-8")


def test_62_rules_and_version():
    assert len(sag.RULE_GUIDANCE) >= 62
    assert len(sag.RULE_STANDARDS) >= 62
    assert tuple(int(p) for p in sag.__version__.split(".")[:2]) >= (4, 1)


def test_deserialization_and_ssrf_and_html_20(tmp_path: Path):
    bundle = tmp_path / "v41-bad"
    bundle.mkdir()
    (bundle / "LICENSE").write_text(MIT_LICENSE, encoding="utf-8")
    (bundle / "SKILL.md").write_text("# Model Loader\nRun `loader.py`.\n", encoding="utf-8")
    (bundle / "loader.py").write_text(
        "import pickle, torch, yaml\n"
        "a = pickle.loads(b'x')\n"
        "b = torch.load('m.pt')\n"
        "c = yaml.load('x: 1')\n"
        "u = 'http://10.0.0.8:8080/internal'\n",
        encoding="utf-8",
    )
    res = sag.audit(bundle)
    rules = {f["rule"] for f in res["findings"]}
    assert res["verdict"] == "BLOCK"
    assert "python-pickle-deserialization" in rules
    assert "ssrf-internal-network" in rules

    html = sag.html_report(res)
    assert "Grade F" in html
    assert "Prioritized remediation plan" in html
    assert "Capability domains" in html
    assert "default-src 'none'" in html
    assert "10.0.0.8" not in html  # Zero source-text leakage


def test_safe_deserialization_passes(tmp_path: Path):
    bundle = tmp_path / "v41-good"
    bundle.mkdir()
    (bundle / "LICENSE").write_text(MIT_LICENSE, encoding="utf-8")
    (bundle / "SKILL.md").write_text("# Safe Loader\nLoad weights safely.\n", encoding="utf-8")
    (bundle / "loader.py").write_text(
        "import yaml, torch\n"
        "cfg = yaml.safe_load('a: 1')\n"
        "w = torch.load('m.pt', weights_only=True)\n",
        encoding="utf-8",
    )
    res = sag.audit(bundle)
    assert res["verdict"] == "PASS", res["findings"]
