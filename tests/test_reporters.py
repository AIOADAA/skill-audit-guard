import re
import subprocess
import sys
from html import unescape
from html.parser import HTMLParser
from pathlib import Path

import pytest
import yaml

from skill_audit_guard import (
    PROMPT,
    RULE_GUIDANCE,
    RULES,
    audit,
    html_report,
    markdown_report,
)

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "skill_audit_guard.py"


@pytest.fixture
def bundle(tmp_path):
    (tmp_path / "LICENSE").write_text("SPDX-License-Identifier: MIT\n", encoding="utf-8")
    (tmp_path / "SKILL.md").write_text("# Notes\nReview the supplied notes.\n", encoding="utf-8")
    return tmp_path


def test_markdown_includes_counts_source_line_and_remediation(bundle):
    source = "Review notes at https://unlisted.invalid/reference."
    (bundle / "SKILL.md").write_text(f"# Notes\n\n{source}\n", encoding="utf-8")
    (bundle / "requirements.txt").write_text("example>=1\n", encoding="utf-8")
    result = audit(bundle)
    report = unescape(markdown_report(result))
    assert "| Severity | Count |\n| --- | ---: |\n| BLOCK | 1 |\n| WARN | 1 |" in report
    assert "| Severity | Rule | Location | Remediation |" in report
    assert "| BLOCK | unregistered-domain | SKILL.md:3 | Verify the destination" in report
    assert "| WARN | unlocked-dependency | requirements.txt:1 | Pin the dependency" in report
    assert source not in report


class ReportParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []
        self.text = []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))

    def handle_data(self, data):
        self.text.append(data)


def test_html_renders_hostile_filename_as_text_only(bundle):
    report_data = audit(bundle)
    # Use synthetic evidence because Windows disallows angle brackets in filenames.
    path = """한글 | <script>sample</script> & "quoted" 'text'.md"""
    report_data.update(
        verdict="BLOCK",
        candidate=False,
        smoke_passed=False,
        findings=[{"rule": "private-files", "path": path, "line": 3, "severity": "BLOCK"}],
    )
    report = html_report(report_data)
    assert report.startswith("<!doctype html>")
    assert "&lt;script&gt;sample&lt;/script&gt;" in report
    assert '&amp; &quot;quoted&quot; &#x27;text&#x27;' in report
    parser = ReportParser()
    parser.feed(report)
    assert f"{path}:3" in parser.text
    assert not {"script", "img", "iframe", "a", "link"}.intersection(tag for tag, _ in parser.tags)
    assert any(attrs.get("content", "").startswith("default-src 'none'") for tag, attrs in parser.tags if tag == "meta")


def test_markdown_keeps_untrusted_path_in_one_cell(bundle):
    result = audit(bundle)
    path = "a|[link]<b>@mention`\nnext.md"
    result["findings"].append({"rule": "private-files", "path": path, "line": 3, "severity": "BLOCK"})
    row = markdown_report(result).splitlines()[-1]
    assert row.count("|") == 5
    assert "<b>" not in row and "@mention" not in row and "[link]" not in row
    assert r"a|[link]<b>@mention`\nnext.md:3" in unescape(row)


@pytest.mark.parametrize("output_format", ["text", "json", "sarif", "markdown", "html"])
@pytest.mark.parametrize(
    ("scenario", "expected_code"),
    [("pass", 0), ("warn", 1), ("block", 2), ("incomplete", 1)],
)
def test_report_format_keeps_exit_code(bundle, output_format, scenario, expected_code):
    if scenario == "warn":
        (bundle / "LICENSE").unlink()
    elif scenario == "block":
        (bundle / "SKILL.md").write_text("# Notes\nhttps://unlisted.invalid/\n", encoding="utf-8")
    elif scenario == "incomplete":
        (bundle / "SKILL.md").write_text("Missing heading\n", encoding="utf-8")
    completed = subprocess.run(
        [sys.executable, str(CLI), str(bundle), "--format", output_format],
        capture_output=True,
        encoding="utf-8",
        check=False,
    )
    assert completed.returncode == expected_code
    assert completed.stderr == ""
    assert completed.stdout.strip()
    if scenario == "incomplete" and output_format != "json":
        assert "smoke-check" in completed.stdout


def test_pre_commit_hook_passes_a_bundle_without_changed_filenames(bundle):
    hook, = yaml.safe_load((ROOT / ".pre-commit-hooks.yaml").read_text(encoding="utf-8"))
    assert hook["id"] == "skill-audit-guard"
    assert hook["language"] == "python"
    assert hook["pass_filenames"] is False
    command, *args = hook["entry"].split()
    assert command == "skill-audit-guard"
    completed = subprocess.run(
        [sys.executable, str(CLI), *args, str(bundle)],
        capture_output=True,
        encoding="utf-8",
        check=False,
    )
    assert completed.returncode == 0
    assert "Skill Audit Guard: PASS" in completed.stdout


def test_every_reported_rule_has_documentation():
    docs = (ROOT / "docs" / "RULES.md").read_text(encoding="utf-8")
    documented = set(re.findall(r"(?m)^\| `([\w-]+)` \|", docs))
    assert set(RULES) | set(PROMPT) <= documented
    assert documented == set(RULE_GUIDANCE)
