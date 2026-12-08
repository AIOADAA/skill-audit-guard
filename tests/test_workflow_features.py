import json
import os
import subprocess
import sys
from html import unescape
from pathlib import Path

import pytest
import yaml
from jsonschema import Draft4Validator

CLI = Path(__file__).resolve().parents[1] / "skill_audit_guard.py"


def scan(bundle, *args, cwd=None):
    return subprocess.run(
        [sys.executable, str(CLI), str(bundle), *args],
        cwd=cwd,
        capture_output=True,
        encoding="utf-8",
        check=False,
    )


def write_bundle(bundle, skill="# Notes\n"):
    bundle.mkdir(parents=True, exist_ok=True)
    (bundle / "LICENSE").write_text("SPDX-License-Identifier: MIT\n", encoding="utf-8")
    (bundle / "SKILL.md").write_text(skill, encoding="utf-8")
    return bundle


@pytest.mark.parametrize("marker", ["", " reason:", " reason:   ", " reason: \u200b", " Reviewed without a reason field"])
def test_inline_requires_a_reason(tmp_path, marker):
    write_bundle(tmp_path, f"# Notes\nSee https://example.invalid/ # skill-audit-ignore[unregistered-domain]{marker}\n")
    result = scan(tmp_path)
    report = json.loads(result.stdout)
    assert result.returncode == 2
    assert report["findings"][0]["rule"] == "unregistered-domain"
    assert "suppressions" not in report


def test_inline_audit_trail_in_all_formats(tmp_path):
    write_bundle(
        tmp_path, "# Notes\nSee https://example.invalid/ "
        "# skill-audit-ignore[unregistered-domain] reason: Reviewed | example <label>\n",
    )
    result = scan(tmp_path)
    report = json.loads(result.stdout)
    assert result.returncode == 0
    assert report["findings"] == [] and report["score"] == 0
    suppressed, = report["suppressions"]
    assert suppressed["rule"] == "unregistered-domain"
    assert suppressed["reason"] == "Reviewed | example <label>"
    assert suppressed["line"] == suppressed["directive_line"] == 2
    assert suppressed["kind"] == "inline"
    assert len(suppressed["fingerprint"]) == 64

    sarif = json.loads(scan(tmp_path, "--format", "sarif").stdout)
    item, = sarif["runs"][0]["results"]
    waiver, = item["suppressions"]
    assert waiver["kind"] == "inSource" and waiver["status"] == "accepted"
    assert waiver["location"]["physicalLocation"]["region"]["startLine"] == 2
    if path := os.environ.get("SKILL_AUDIT_SARIF_SCHEMA"):
        schema = json.loads(Path(path).read_text(encoding="utf-8"))
        Draft4Validator(schema, format_checker=Draft4Validator.FORMAT_CHECKER).validate(sarif)

    markdown = scan(tmp_path, "--format", "markdown").stdout
    assert "### Suppressed findings" in markdown
    assert "Reviewed | example <label>" in unescape(markdown)
    assert "<label>" not in markdown
    html = scan(tmp_path, "--format", "html").stdout
    assert "Reviewed | example &lt;label&gt;" in html
    assert "Suppressed findings:" in scan(tmp_path, "--format", "text").stdout


def test_only_next_matching_rule_is_suppressed(tmp_path):
    write_bundle(tmp_path, "# Notes\n"
                 "# skill-audit-ignore[unregistered-domain] reason: Approved reference\n"
                 "See https://example.invalid/\nSee https://another.invalid/\n")
    result = scan(tmp_path)
    report = json.loads(result.stdout)
    assert result.returncode == 2
    assert [hit["line"] for hit in report["findings"]] == [4]
    assert [hit["directive_line"] for hit in report["suppressions"]] == [2]


def test_python_string_is_not_an_inline_comment(tmp_path):
    write_bundle(tmp_path)
    source = tmp_path / "sample.py"
    source.write_text(
        'data = "See https://example.invalid/ # skill-audit-ignore[unregistered-domain] reason: fixture"\n',
        encoding="utf-8",
    )
    result = scan(tmp_path)
    report = json.loads(result.stdout)
    assert result.returncode == 2
    assert "suppressions" not in report


def test_valid_python_comment_is_suppressed(tmp_path):
    write_bundle(tmp_path)
    (tmp_path / "sample.py").write_text(
        "REFERENCE = 'https://example.invalid/' # skill-audit-ignore[unregistered-domain] reason: Reviewed reference\n",
        encoding="utf-8",
    )
    (tmp_path / "smoke.json").write_text(
        '{"checks":[{"file":"sample.py","contains":"REFERENCE"}]}', encoding="utf-8",
    )
    result = scan(tmp_path)
    assert result.returncode == 0
    assert json.loads(result.stdout)["suppressions"][0]["path"] == "sample.py"


def test_baseline_excludes_only_approved_file_fingerprints(tmp_path):
    bundle = write_bundle(tmp_path / "bundle")
    approved = bundle / "approved.md"
    approved.write_text("Reference https://approved.invalid/\n", encoding="utf-8")
    previous = json.loads(scan(bundle, "--fingerprints").stdout)
    finding, = previous["findings"]
    baseline = tmp_path / "baseline.json"
    baseline.write_text(json.dumps({
        "findings": [{"fingerprint": finding["fingerprint"], "reason": "Reviewed in the fixture"}],
    }), encoding="utf-8")
    assert scan(bundle, "--baseline", str(baseline)).returncode == 0
    approved.write_bytes(b"Reference https://approved.invalid/\r\n")
    assert scan(bundle, "--baseline", str(baseline)).returncode == 0

    sarif = json.loads(scan(bundle, "--baseline", str(baseline), "--format", "sarif").stdout)
    item, = sarif["runs"][0]["results"]
    assert item["suppressions"] == [{"kind": "external", "justification": "Reviewed in the fixture",
                                      "status": "accepted"}]
    (bundle / "new.md").write_text("Reference https://new.invalid/\n", encoding="utf-8")
    result = scan(bundle, "--baseline", str(baseline))
    report = json.loads(result.stdout)
    assert result.returncode == 2
    assert [hit["path"] for hit in report["findings"]] == ["new.md"]
    assert [hit["path"] for hit in report["suppressions"]] == ["approved.md"]

    approved.write_text("Reference https://changed.invalid/\n", encoding="utf-8")
    result = scan(bundle, "--baseline", str(baseline))
    assert result.returncode == 2
    assert "suppressions" not in json.loads(result.stdout)


def test_malformed_baseline_fails_closed(tmp_path):
    bundle = write_bundle(tmp_path / "bundle")
    baseline = tmp_path / "baseline.json"
    baseline.write_text('{"findings":[{"fingerprint":"wrong"}]}', encoding="utf-8")
    result = scan(bundle, "--baseline", str(baseline))
    assert result.returncode == 2 and result.stdout == ""
    assert "baseline finding fingerprints" in result.stderr


def git(path, *args):
    return subprocess.run(
        ["git", "-c", "user.name=Audit Test", "-c", "user.email=fixture@example.invalid",
         "-c", "commit.gpgsign=false", *args],
        cwd=path,
        capture_output=True,
        check=True,
    )


@pytest.fixture
def checkout(tmp_path):
    git(tmp_path, "init", "--quiet")
    write_bundle(tmp_path / "untouched", "# Notes\nSee https://example.invalid/\n")
    write_bundle(tmp_path / "touched bundle")
    (tmp_path / "loose space.md").write_text("Old notes\n", encoding="utf-8")
    git(tmp_path, "add", "--", ".")
    git(tmp_path, "commit", "--quiet", "-m", "Synthetic benchmark fixture")
    return tmp_path


def test_git_diff_scopes_bundles_and_tracked_files(checkout):
    (checkout / "touched bundle" / "SKILL.md").write_text("# Updated notes\n", encoding="utf-8")
    (checkout / "loose space.md").write_text("See https://new.invalid/\n", encoding="utf-8")
    result = scan(checkout, "--git-diff", "HEAD", cwd=checkout)
    report = json.loads(result.stdout)
    assert result.returncode == 2
    assert report["git_diff"]["bundles"] == ["touched bundle"]
    assert report["git_diff"]["files"] == ["loose space.md"]
    assert [hit["path"] for hit in report["findings"]] == ["loose space.md"]
    result = scan(checkout / "touched bundle", "--git-diff", "HEAD", cwd=checkout)
    assert result.returncode == 0
    assert json.loads(result.stdout)["git_diff"]["bundles"] == ["."]


def test_git_diff_no_changes_and_invalid_ref(checkout):
    result = scan(checkout, "--git-diff", "HEAD", cwd=checkout)
    report = json.loads(result.stdout)
    assert result.returncode == 0
    assert report["git_diff"]["files"] == report["git_diff"]["bundles"] == []
    result = scan(checkout, "--git-diff=--help", cwd=checkout)
    assert result.returncode == 2
    assert "base ref" in result.stderr and result.stdout == ""


def test_git_diff_rechecks_bundle_on_skill_file_deletion(checkout):
    (checkout / "touched bundle" / "SKILL.md").unlink()
    result = scan(checkout, "--git-diff", "HEAD", cwd=checkout)
    report = json.loads(result.stdout)
    assert result.returncode == 1
    assert report["findings"] == [
        {"rule": "missing-instructions", "path": "touched bundle/SKILL.md", "line": 1, "severity": "WARN"},
    ]


def test_git_diff_baseline_keeps_paths_relative_to_requested_root(checkout):
    bundle = checkout / "touched bundle"
    existing = bundle / "previous.md"
    existing.write_text("See https://approved.invalid/\n", encoding="utf-8")
    git(checkout, "add", "--", str(existing))
    git(checkout, "commit", "--quiet", "-m", "Synthetic reviewed reference")
    previous = scan(checkout, "--git-diff", "HEAD~1", "--fingerprints")
    reviewed = next(hit for hit in json.loads(previous.stdout)["findings"] if hit["path"].endswith("previous.md"))
    baseline = checkout / "local-baseline.json"
    baseline.write_text(json.dumps({"findings": [reviewed]}), encoding="utf-8")
    (bundle / "SKILL.md").write_text("# Updated notes\n", encoding="utf-8")
    result = scan(checkout, "--git-diff", "HEAD", "--baseline", str(baseline))
    report = json.loads(result.stdout)
    assert result.returncode == 0
    assert report["findings"] == []
    assert report["suppressions"][0]["fingerprint"] == reviewed["fingerprint"]


def test_release_workflow_keeps_write_permission_in_publish_job():
    workflow = yaml.safe_load((CLI.parent / ".github/workflows/release.yml").read_text(encoding="utf-8"))
    assert workflow["on"]["push"]["tags"] == ["v*.*.*"]
    assert workflow["permissions"]["contents"] == "read"
    assert workflow["jobs"]["publish"]["needs"] == "package"
    assert workflow["jobs"]["publish"]["permissions"]["contents"] == "write"
    commands = "\n".join(step.get("run", "") for step in workflow["jobs"]["package"]["steps"])
    for command in ("ruff check", "python -m pytest", "benchmarks.adversarial_80", "python -m build", "sha256sum"):
        assert command in commands
