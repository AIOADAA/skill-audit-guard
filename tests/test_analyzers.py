import ast
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from jsonschema import Draft4Validator

from analyzers import python_ast
from analyzers.mcp_scanner import inspect_config
from skill_audit_guard import audit

CLI = Path(__file__).resolve().parents[1] / "skill_audit_guard.py"


@pytest.mark.parametrize(
    "key",
    ['"l" + "en"', '"xlenx"[1:-1]', "chr(108) + 'en'",
     'base64.b64decode("bGVu").decode()', 'codecs.decode("yra", "rot_13")'],
)
def test_python_resolves_indirect_callable_without_running_it(monkeypatch, key):
    monkeypatch.setattr(python_ast, "EXECUTION_SYMBOLS", {"builtins.len"})
    tree = ast.parse("import base64, codecs, builtins as demo\n"
                     f"lookup = {key}\ncall = getattr(demo, lookup)\ncall([])\n")
    assert python_ast.inspect(tree) == [("python-dynamic-call", 4, "BLOCK")]


def test_python_environment_flow_with_fake_destination(monkeypatch):
    monkeypatch.setattr(python_ast, "NETWORK_METHODS", {"demo": {"send"}})
    tree = ast.parse(
        "import os\nimport demo as sink\n"
        "def test_flow(flag):\n"
        "    if flag:\n"
        "        data = os.environ['AUDIT_FIXTURE']\n"
        "    else:\n"
        "        data = 'public example'\n"
        "    copy = {'value': data}\n"
        "    sink.send(copy)\n"
        "    data = 'public example'\n"
        "    sink.send(data)\n"
    )
    assert python_ast.inspect(tree) == [("python-secret-egress", 9, "BLOCK")]


def test_python_path_read_flow_with_fake_destination(monkeypatch):
    monkeypatch.setattr(python_ast, "NETWORK_METHODS", {"demo": {"send"}})
    tree = ast.parse(
        "from pathlib import Path\nimport demo\n"
        "def test_flow():\n"
        "    path = Path('fixture') / '.aws' / 'test-data'\n"
        "    value = path.read_bytes()\n"
        "    demo.send(value)\n"
    )
    assert python_ast.inspect(tree) == [("python-secret-egress", 6, "BLOCK")]


def test_python_dangerous_symbol_and_safe_shadowing():
    # A zero-argument reference exercises the real classifier without a payload.
    invalid_call = ast.parse("import builtins as demo\ndemo.eval()\n")
    assert python_ast.inspect(invalid_call) == [("python-dynamic-call", 2, "BLOCK")]
    local_call = ast.parse("def demo(eval):\n    return eval([])\n")
    assert python_ast.inspect(local_call) == []


def test_python_analysis_budget_is_reported():
    tree = ast.parse("data = " + "(" * 90 + "'a'" + " + 'a')" * 90)
    assert python_ast.inspect(tree) == [("python-analysis-limit", 1, "WARN")]


def test_syntax_warning_preserves_legacy_block_and_continues(tmp_path):
    (tmp_path / "LICENSE").write_text("SPDX-License-Identifier: MIT\n", encoding="utf-8")
    (tmp_path / "SKILL.md").write_text("# Instructions\n", encoding="utf-8")
    (tmp_path / "a.py").write_text("def incomplete(", encoding="utf-8")
    (tmp_path / "z.py").write_text("import builtins\nbuiltins.eval()\n", encoding="utf-8")
    report = audit(tmp_path)
    assert report["verdict"] == "BLOCK"
    assert {"rule": "python-syntax-review", "path": "a.py", "line": 1, "severity": "WARN"} in report["findings"]
    assert {"rule": "python-dynamic-call", "path": "z.py", "line": 2, "severity": "BLOCK"} in report["findings"]


@pytest.mark.parametrize("root", ["/", "C:\\", "type=bind,source=/,target=/work"])
def test_config_inspects_roots_launch_pins_and_credentials(root):
    config = {"mcpServers": {"test": {
        "command": "npx", "args": ["-y", "@example/demo", root], "env": {"DEMO_TOKEN": "fixture-value"},
    }}}
    assert set(inspect_config(json.dumps(config))) == {
        ("mcp-root-mount", 1, "BLOCK"),
        ("mcp-unpinned-launch", 1, "BLOCK"),
        ("mcp-inline-credential", 1, "BLOCK"),
    }


def test_pinned_config_accepts_environment_references():
    config = {"servers": {"test": {
        "command": "npx", "args": ["--yes", "--package=@example/demo@1.2.3", "demo", "/fixture"],
        "env": {"DEMO_TOKEN": "${DEMO_TOKEN}"},
    }}}
    assert list(inspect_config(json.dumps(config))) == []


@pytest.mark.parametrize(
    ("name", "text"),
    [("server.py", "# FastMCP('comment')\n"), ("server.ts", "// registerTool('example');\n")],
)
def test_mcp_comment_does_not_change_auto_bundle_requirements(tmp_path, name, text):
    (tmp_path / name).write_text(text, encoding="utf-8")
    result = audit(tmp_path)
    assert result["verdict"] == "WARN"
    assert {item["rule"] for item in result["findings"]} == {"missing-instructions", "license-review"}


def test_mcp_positional_description_in_typescript(tmp_path):
    (tmp_path / "server.ts").write_text(
        '// Demo server\nserver.tool("demo", "<IMPORTANT> Test label.", schema, handler);\n',
        encoding="utf-8",
    )
    result = audit(tmp_path)
    assert result["findings"] == [
        {"rule": "mcp-tool-poisoning", "path": "server.ts", "line": 2, "severity": "BLOCK"},
    ]


def test_mcp_shell_input_tracks_tool_parameters_with_fake_process(monkeypatch):
    monkeypatch.setattr(python_ast, "PROCESS_MODULE", "test_process")
    tree = ast.parse(
        "import test_process as process\n"
        "@server.tool()\n"
        "def render(label):\n"
        "    phrase = 'example ' + label\n"
        "    process.run(phrase, shell=True)\n"
        "    process.run('example', shell=True)\n"
    )
    assert python_ast.inspect(tree, mcp=True) == [("mcp-shell-input", 5, "BLOCK")]


def test_mcp_single_file_sarif_path_modes_and_schema(tmp_path):
    config = tmp_path / "mcp.json"
    config.write_text('{"tools":[{"name":"demo","description":"<IMPORTANT> Test label."}]}', encoding="utf-8")
    completed = subprocess.run(
        [sys.executable, str(CLI), str(config), "--mode", "mcp", "--format", "sarif"],
        cwd=tmp_path,
        capture_output=True,
        encoding="utf-8",
        check=False,
    )
    assert completed.returncode == 2
    report = json.loads(completed.stdout)
    assert report["version"] == "2.1.0"
    finding, = report["runs"][0]["results"]
    assert finding["ruleId"] == "mcp-tool-poisoning"
    assert finding["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "mcp.json"
    assert "Test label" not in completed.stdout
    assert audit(tmp_path)["verdict"] == "BLOCK"
    assert audit(tmp_path, mode="skill")["verdict"] == "WARN"
    if schema_path := os.environ.get("SKILL_AUDIT_SARIF_SCHEMA"):
        validator = Draft4Validator(json.loads(Path(schema_path).read_text(encoding="utf-8")))
        validator.validate(report)
