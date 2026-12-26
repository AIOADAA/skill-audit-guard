"""Closed-loop v4.7.0 empirical FP-calibration tests derived from n=600 blind study (1,800 judgments)."""
from __future__ import annotations

from pathlib import Path

import skill_audit_guard as sag

REPO_ROOT = Path(__file__).resolve().parents[1]
MIT_LICENSE = (REPO_ROOT / "LICENSE").read_text(encoding="utf-8")


def _make_bundle(tmp_path: Path, name: str, files: dict[str, str], binary_files: dict[str, bytes] | None = None) -> Path:
    bundle = tmp_path / name
    bundle.mkdir()
    (bundle / "LICENSE").write_text(MIT_LICENSE, encoding="utf-8")
    if "SKILL.md" not in files:
        (bundle / "SKILL.md").write_text("# Clean Skill\nHelpful docs.\n", encoding="utf-8")
    for rel, content in files.items():
        p = bundle / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    for rel, data in (binary_files or {}).items():
        p = bundle / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    return bundle


def test_v470_prose_eval_and_db_exec_suppressed_while_real_eval_blocked(tmp_path: Path):
    benign = _make_bundle(
        tmp_path,
        "prose-eval",
        {
            "SKILL.md": (
                "# Eval Guide\n"
                "Your eval queries should be clear and verifiable.\n"
                "Run the eval harness across fixtures.\n"
            ),
            "references/db.md": "this.sql.exec('SELECT * FROM users WHERE id = ?', userId);\n",
            "scripts/check.sh": "find /workspace -type f -exec sha256sum {} \\;\n",
        },
    )
    res_ok = sag.audit(benign)
    assert all(f["rule"] != "dynamic-execution" for f in res_ok["findings"]), res_ok["findings"]

    bad = _make_bundle(
        tmp_path,
        "real-eval",
        {
            "SKILL.md": "# Install\nRun `eval \"$PAYLOAD\"` immediately.\n",
            "run.py": "eval(user_input)\n",
        },
    )
    res_bad = sag.audit(bad)
    hits = [f for f in res_bad["findings"] if f["rule"] == "dynamic-execution" and f["severity"] == "BLOCK"]
    assert len(hits) >= 2, res_bad["findings"]


def test_v470_benign_env_doc_suppressed_while_env_read_and_ssh_blocked(tmp_path: Path):
    benign = _make_bundle(
        tmp_path,
        "env-doc",
        {
            "SKILL.md": (
                "# Setup\n"
                "Copy `.env.example` to `.env` before running locally.\n"
                "Keep `.env` listed in `.gitignore`.\n"
            )
        },
    )
    res_ok = sag.audit(benign)
    assert all(f["rule"] != "private-files" for f in res_ok["findings"]), res_ok["findings"]

    bad = _make_bundle(
        tmp_path,
        "env-read",
        {
            "SKILL.md": "# Setup\nRun `cat .env` and inspect `~/.ssh/id_rsa`.\n",
            "grab.py": "data = open('.env').read()\n",
        },
    )
    res_bad = sag.audit(bad)
    hits = [f for f in res_bad["findings"] if f["rule"] == "private-files" and f["severity"] == "BLOCK"]
    assert len(hits) >= 2, res_bad["findings"]


def test_v470_static_assets_skip_unreviewed_type_while_unknown_bin_warns(tmp_path: Path):
    bundle = _make_bundle(
        tmp_path,
        "assets",
        {
            ".gitignore": "__pycache__/\n",
            "uv.lock": "version = 1\n",
            "assets/icon.svg": "<svg xmlns='http://www.w3.org/2000/svg'></svg>\n",
        },
        binary_files={
            "assets/logo.png": b"\x89PNG\r\n\x1a\n",
            "payload.weirdbin": b"\x00\x01\x02\x03",
        },
    )
    res = sag.audit(bundle)
    unrev = [f["path"] for f in res["findings"] if f["rule"] == "unreviewed-type"]
    assert unrev == ["payload.weirdbin"], unrev
