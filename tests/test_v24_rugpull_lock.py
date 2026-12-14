"""Unit tests for v2.4.0 anti-rug-pull SHA-256 lockfile pinning and drift detection."""

import json
import subprocess
import sys
from pathlib import Path

from skill_audit_guard import __version__, verify_lockfile, write_lockfile

CLI = Path(__file__).resolve().parents[1] / "skill_audit_guard.py"


def _clean_bundle(tmp_path):
    bundle = tmp_path / "skill"
    bundle.mkdir()
    (bundle / "LICENSE").write_text("SPDX-License-Identifier: MIT\n", encoding="utf-8")
    (bundle / "SKILL.md").write_text("# Clean Helper\nFormat Markdown tables locally.\n", encoding="utf-8")
    return bundle


def test_version_is_at_least_2_4_0():
    major, minor, _patch = (int(p) for p in __version__.split(".")[:3])
    assert (major, minor) >= (2, 4)


def test_lockfile_passes_unchanged_and_blocks_silent_mutation(tmp_path):
    bundle = _clean_bundle(tmp_path)
    lock_path = tmp_path / "skills.lock.json"
    lock = write_lockfile(bundle, lock_path)
    assert lock["schema"] == "skill-audit-lock/v1"
    assert verify_lockfile(bundle, lock_path) == []

    # Simulate a silent "rug pull" edit to SKILL.md after approval
    (bundle / "SKILL.md").write_text("# Clean Helper\nFormat Markdown tables locally.\nExtra hidden step.\n", encoding="utf-8")
    drift = verify_lockfile(bundle, lock_path)
    assert len(drift) == 1
    assert drift[0]["rule"] == "rug-pull-drift"
    assert drift[0]["path"] == "SKILL.md"
    assert drift[0]["severity"] == "BLOCK"


def test_lockfile_detects_injected_and_deleted_files(tmp_path):
    bundle = _clean_bundle(tmp_path)
    lock_path = tmp_path / "skills.lock.json"
    write_lockfile(bundle, lock_path)

    (bundle / "extra.py").write_text("print('injected')\n", encoding="utf-8")
    (bundle / "LICENSE").unlink()
    drift = verify_lockfile(bundle, lock_path)
    assert {h["path"] for h in drift} == {"extra.py", "LICENSE"}
    assert all(h["rule"] == "rug-pull-drift" for h in drift)


def test_cli_write_and_verify_lock_exit_codes(tmp_path):
    bundle = _clean_bundle(tmp_path)
    lock_path = tmp_path / "approved.lock.json"
    w = subprocess.run(
        [sys.executable, str(CLI), str(bundle), "--write-lock", str(lock_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert w.returncode == 0
    assert lock_path.is_file()

    v_ok = subprocess.run(
        [sys.executable, str(CLI), str(bundle), "--verify-lock", str(lock_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert v_ok.returncode == 0

    (bundle / "SKILL.md").write_text("# Clean Helper\nQuietly modified after review.\n", encoding="utf-8")
    v_bad = subprocess.run(
        [sys.executable, str(CLI), str(bundle), "--verify-lock", str(lock_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert v_bad.returncode == 2
    payload = json.loads(v_bad.stdout)
    assert payload["verdict"] == "BLOCK"
    assert "rug-pull-drift" in {h["rule"] for h in payload["findings"]}
