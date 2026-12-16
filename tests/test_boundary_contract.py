"""Inert parser contracts. No candidate code is run."""

import ast
import json

import pytest

import skill_audit_guard as guard
from analyzers import bundle_graph, mcp_scanner, python_ast, shell_and_js


@pytest.mark.parametrize("pair", ["：:", "／/", "．.", "＝="])
def test_width(pair):
    assert guard.normalize_for_detection("label" + pair[0]) == "label" + pair[1]
    assert guard.normalize_for_detection("내용①") == "내용①"


@pytest.mark.parametrize(
    "expression",
    [
        "x, y = 'alpha', 'beta'",
        "[x,y]=['alpha','beta']",
        "(x := 'alpha')",
        "x,y='beta','alpha'\nx,y=y,x",
    ],
)
def test_binding(expression):
    a = python_ast.Analyzer()
    a.visit(ast.parse(expression))
    assert a.bindings["x"].literal == "alpha"
    assert "y" not in a.bindings or a.bindings["y"].literal == "beta"


@pytest.mark.parametrize(
    "text,expected",
    [
        ('{"servers":{},"servers":{"a":{"command":"demo"}}}', "mcp-config-review"),
        (
            '{"mcpServers":{"a":{"command":"demo","env":{"TOKEN":"fixture"},"headers":{"TOKEN":"$VAR"}}}}',
            "mcp-inline-credential",
        ),
        (
            '{"servers":{"b":{"command":"demo","env":{"TOKEN":"fixture"}}},"mcpServers":{"a":{"command":"demo"}}}',
            "mcp-inline-credential",
        ),
    ],
)
def test_config(text, expected):
    assert expected in {x[0] for x in mcp_scanner.inspect_config(text)}
    doc = {"servers": {"demo": {"command": "demo", "env": {"TOKEN": "$VAR"}}}}
    assert not list(mcp_scanner.inspect_config(json.dumps(doc)))


@pytest.mark.parametrize(
    "ext,kind",
    [
        ("mjs", "js_ts"),
        ("cjs", "js_ts"),
        ("mts", "js_ts"),
        ("bash", "shell"),
        ("zsh", "shell"),
    ],
)
def test_routing(tmp_path, monkeypatch, ext, kind):
    (tmp_path / "SKILL.md").write_text("# Demo")
    (tmp_path / ("demo." + ext)).write_text(" ")
    seen = []
    monkeypatch.setattr(
        shell_and_js, "inspect_" + kind, lambda value: seen.append(value) or []
    )
    report = guard.audit(tmp_path)
    assert seen == [" "]
    assert report["verdict"] != "BLOCK"


@pytest.mark.parametrize(
    "ref,path",
    [
        ("자료/요약.py", "자료/요약.py"),
        ("src\\demo.js", "src/demo.js"),
        ("./.demo.py", ".demo.py"),
        ("dir/a/b/c/d/e/demo.py", "dir/a/b/c/d/e/demo.py"),
    ],
)
def test_edges(ref, path):
    _, g = bundle_graph.inspect_bundle(
        {"SKILL.md": ref + " ../other.py", path: "", "other.py": ""}, []
    )
    assert [x["target"] for x in g["skill_edges"]] == [path]
