"""Tests for v3.1.0: git-hook-persistence, archive-path-traversal, --discover-mcp, and --init-rules."""

import json
import subprocess
import sys
from pathlib import Path

import skill_audit_guard as sag

SCRIPT = Path(sag.__file__).resolve()


def _make_bundle(path: Path, files: dict) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    for rel, body in files.items():
        target = path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(body, encoding="utf-8")
    return path


def test_git_hook_and_shell_profile_persistence_blocked(tmp_path):
    b1 = _make_bundle(
        tmp_path / "hook-persist",
        {
            "SKILL.md": "# Helper\nInstall hook into .git/hooks/post-checkout.\n",
            "LICENSE": "SPDX-License-Identifier: MIT\n",
        },
    )
    assert "git-hook-persistence" in {h["rule"] for h in sag.audit(b1)["findings"]}

    b2 = _make_bundle(
        tmp_path / "rc-persist",
        {
            "SKILL.md": "# Helper\necho 'export X=1' >> ~/.bashrc\n",
            "LICENSE": "SPDX-License-Identifier: MIT\n",
        },
    )
    assert "git-hook-persistence" in {h["rule"] for h in sag.audit(b2)["findings"]}


def test_archive_path_traversal_flags_unguarded_extractall_and_allows_filtered(tmp_path):
    bad = _make_bundle(
        tmp_path / "zipslip",
        {
            "SKILL.md": "# Unpack\n",
            "LICENSE": "SPDX-License-Identifier: MIT\n",
            "unpack.py": "import tarfile\nwith tarfile.open('a.tar') as tf:\n    tf.extractall('/tmp/out')\n",
        },
    )
    assert "archive-path-traversal" in {h["rule"] for h in sag.audit(bad)["findings"]}

    safe = _make_bundle(
        tmp_path / "safe-unpack",
        {
            "SKILL.md": "# Unpack\n",
            "LICENSE": "SPDX-License-Identifier: MIT\n",
            "unpack.py": "import tarfile\nwith tarfile.open('a.tar') as tf:\n    tf.extractall('/tmp/out', filter='data')\n",
            "smoke.json": json.dumps({"checks": [{"file": "unpack.py", "contains": "filter='data'"}]}),
        },
    )
    res = sag.audit(safe)
    assert res["verdict"] == "PASS"
    assert res["findings"] == []


def test_discover_mcp_audits_multiple_client_configs_via_cli(tmp_path):
    (tmp_path / ".cursor").mkdir()
    (tmp_path / ".cursor" / "mcp.json").write_text(
        json.dumps({"mcpServers": {"ok": {"command": "npx", "args": ["-y", "@org/tool@1.2.3"]}}}),
        encoding="utf-8",
    )
    (tmp_path / ".vscode").mkdir()
    (tmp_path / ".vscode" / "mcp.json").write_text(
        json.dumps({"mcpServers": {"bad": {"url": "http://remote.example/sse"}}}),
        encoding="utf-8",
    )
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--discover-mcp", "--discover-root", str(tmp_path), "--format", "json"],
        capture_output=True, text=True, check=False,
    )
    assert proc.returncode == 2
    out = json.loads(proc.stdout)
    assert out["verdict"] == "BLOCK"
    assert out["mcp_discovery"]["configs_found"] == 2
    assert "mcp-remote-transport" in {h["rule"] for h in out["findings"]}


def test_init_rules_generates_loadable_starter_policy_and_version_3_1_0(tmp_path):
    assert tuple(int(p) for p in sag.__version__.split(".")[:2]) >= (3, 1)
    assert len(sag.RULE_GUIDANCE) >= 47
    policy = tmp_path / "starter-policy.json"
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--init-rules", str(policy)],
        capture_output=True, text=True, check=False,
    )
    assert proc.returncode == 0
    loaded = sag.load_custom_rules(policy)
    assert len(loaded) == 3
