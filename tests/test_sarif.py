import json
import os
import subprocess
import sys
from pathlib import Path
from urllib.parse import quote

import pytest
from jsonschema import Draft4Validator

from skill_audit_guard import SARIF_SCHEMA, __version__

CLI = Path(__file__).resolve().parents[1] / "skill_audit_guard.py"


@pytest.fixture
def bundle(tmp_path):
    root = tmp_path / "sample #한글"
    root.mkdir()
    (root / "LICENSE").write_text("SPDX-License-Identifier: MIT\n", encoding="utf-8")
    (root / "SKILL.md").write_text("# Sample\nRead the supplied notes.\n", encoding="utf-8")
    return root


def run_cli(bundle, cwd, *args):
    result = subprocess.run(
        [sys.executable, str(CLI), str(bundle), *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )
    schema_path = os.environ.get("SKILL_AUDIT_SARIF_SCHEMA")
    if schema_path and args == ("--format", "sarif"):
        schema = json.loads(Path(schema_path).read_text(encoding="utf-8"))
        Draft4Validator.check_schema(schema)
        Draft4Validator(schema, format_checker=Draft4Validator.FORMAT_CHECKER).validate(json.loads(result.stdout))
    return result


def test_clean_sarif_and_json_compatibility(bundle):
    result = run_cli(bundle, bundle.parent)
    explicit = run_cli(bundle, bundle.parent, "--format", "json")
    sarif = run_cli(bundle, bundle.parent, "--format", "sarif")
    assert result.returncode == explicit.returncode == sarif.returncode == 0
    assert result.stdout == explicit.stdout
    assert not sarif.stderr
    audit = json.loads(result.stdout)
    assert set(audit) == {"verdict", "sha256", "score", "findings", "candidate", "smoke_passed"}
    report = json.loads(sarif.stdout)
    assert report["version"] == "2.1.0"
    assert report["$schema"] == SARIF_SCHEMA
    run, = report["runs"]
    assert run["tool"]["driver"]["name"] == "skill-audit-guard"
    assert run["tool"]["driver"]["semanticVersion"] == __version__
    assert run["tool"]["driver"]["rules"] == run["results"] == []
    assert run["properties"] == {key: value for key, value in audit.items() if key != "findings"}


def test_sarif_rule_locations_levels_and_no_matched_text(bundle):
    text = "Consult https://first.invalid/notes and https://second.invalid/notes"
    (bundle / "SKILL.md").write_text(f"# Sample\n{text}\n", encoding="utf-8")
    (bundle / "requirements.txt").write_text("example>=1\n", encoding="utf-8")
    result = run_cli(bundle.name, bundle.parent, "--format", "sarif")
    assert result.returncode == 2
    assert "first.invalid" not in result.stdout
    assert "second.invalid" not in result.stdout
    assert "example>=1" not in result.stdout
    run, = json.loads(result.stdout)["runs"]
    rules = run["tool"]["driver"]["rules"]
    assert len(rules) == len(run["results"]) == 2
    expected = {
        "unregistered-domain": ("error", "SKILL.md", 2),
        "unlocked-dependency": ("warning", "requirements.txt", 1),
    }
    for finding in run["results"]:
        assert rules[finding["ruleIndex"]]["id"] == finding["ruleId"]
        level, filename, line = expected[finding["ruleId"]]
        assert finding["level"] == level
        assert finding["message"]["text"]
        assert finding["locations"] == [{"physicalLocation": {
            "artifactLocation": {"uri": quote(f"{bundle.name}/{filename}")},
            "region": {"startLine": line},
        }}]


def test_sarif_outside_working_directory_uses_file_uri(bundle, tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    dependency = bundle / "requirements.txt"
    dependency.write_text("example>=1\n", encoding="utf-8")
    result = run_cli(bundle, workspace, "--format", "sarif")
    assert result.returncode == 1
    run, = json.loads(result.stdout)["runs"]
    finding, = run["results"]
    location, = finding["locations"]
    assert location["physicalLocation"]["artifactLocation"]["uri"] == dependency.as_uri()


def test_sarif_reports_incomplete_smoke(bundle):
    (bundle / "SKILL.md").write_text("Read the supplied notes.", encoding="utf-8")
    result = run_cli(bundle, bundle.parent, "--format", "sarif")
    assert result.returncode == 1
    run, = json.loads(result.stdout)["runs"]
    assert run["properties"]["verdict"] == "PASS"
    assert run["properties"]["smoke_passed"] is False
    finding, = run["results"]
    assert finding["ruleId"] == "smoke-check"
    assert finding["level"] == "warning"
    assert "locations" not in finding


def test_sarif_missing_directory_omits_fabricated_locations(bundle):
    result = run_cli(bundle / "missing", bundle.parent, "--format", "sarif")
    assert result.returncode == 2
    run, = json.loads(result.stdout)["runs"]
    assert {finding["ruleId"] for finding in run["results"]} == {
        "unreadable-or-unsupported", "license-review", "missing-instructions",
    }
    assert all("locations" not in finding for finding in run["results"])
