"""Zero-dependency JSON-RPC 2.0 MCP stdio server for skill-audit-guard.

Exposes offline static skill & MCP auditing directly to MCP clients
(Claude Desktop, Claude Code, Cursor, Antigravity, Windsurf) with zero
third-party dependencies and zero execution of audited code.
"""
from __future__ import annotations

import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any, BinaryIO

import skill_audit_guard as sag

PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "skill-audit-guard"
SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
MAX_TEXT_BYTES = 512 * 1024

TOOLS: list[dict[str, Any]] = [
    {
        "name": "audit_skill_text",
        "description": (
            "Audit raw SKILL.md, MCP config JSON, or script text completely offline "
            "without executing any candidate code. Findings never include raw secret text."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "content": {
                    "type": "string",
                    "description": "Raw text of a SKILL.md, mcp.json, or script file to audit.",
                },
                "filename": {
                    "type": "string",
                    "default": "SKILL.md",
                    "description": "Virtual filename used to select parsers (e.g. SKILL.md, mcp.json, helper.py).",
                },
                "mode": {
                    "type": "string",
                    "enum": ["auto", "skill", "mcp"],
                    "default": "auto",
                    "description": "Audit mode: auto, skill, or mcp.",
                },
                "allow_domains": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional allowlisted network hostnames.",
                },
            },
            "required": ["content"],
        },
    },
    {
        "name": "audit_local_bundle",
        "description": (
            "Audit a local agent skill directory, file, or multi-skill monorepo offline "
            "without executing scripts or hooks."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Absolute or relative local path to a skill bundle or repository.",
                },
                "recursive": {
                    "type": "boolean",
                    "default": False,
                    "description": "Discover and audit every SKILL.md bundle under path.",
                },
                "mode": {
                    "type": "string",
                    "enum": ["auto", "skill", "mcp"],
                    "default": "auto",
                },
                "allow_domains": {
                    "type": "array",
                    "items": {"type": "string"},
                },
            },
            "required": ["path"],
        },
    },
    {
        "name": "audit_github_repo",
        "description": (
            "Opt-in remote static audit of a public GitHub repository (owner/repo[@ref] or URL) "
            "via GitHub API without cloning or executing code."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo": {
                    "type": "string",
                    "description": "GitHub repository spec (e.g. 'owner/repo', 'owner/repo@main', or full URL).",
                },
                "recursive": {
                    "type": "boolean",
                    "default": False,
                    "description": "Audit every SKILL.md bundle inside a multi-skill monorepo.",
                },
                "mode": {
                    "type": "string",
                    "enum": ["auto", "skill", "mcp"],
                    "default": "auto",
                },
                "allow_domains": {
                    "type": "array",
                    "items": {"type": "string"},
                },
            },
            "required": ["repo"],
        },
    },
    {
        "name": "discover_local_mcp",
        "description": (
            "Auto-discover and statically audit MCP client configuration files "
            "(.mcp.json, .cursor/mcp.json, .vscode/mcp.json, Claude configs) under a directory."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "root": {
                    "type": "string",
                    "description": "Root directory to search for MCP configuration files (defaults to cwd).",
                },
                "allow_domains": {
                    "type": "array",
                    "items": {"type": "string"},
                },
            },
        },
    },
    {
        "name": "generate_fix_plan",
        "description": (
            "Audit raw SKILL.md, script, or MCP config text offline and return a prioritized "
            "zero-leak remediation plan (P0/P1 actions, OWASP/CWE mapping, and verification steps)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "content": {
                    "type": "string",
                    "description": "Raw text of a SKILL.md, mcp.json, or script file to audit and remediate.",
                },
                "filename": {
                    "type": "string",
                    "default": "SKILL.md",
                },
                "allow_domains": {
                    "type": "array",
                    "items": {"type": "string"},
                },
            },
            "required": ["content"],
        },
    },
    {
        "name": "autofix_skill_text",
        "description": (
            "Deterministically remediate safe static findings in SKILL.md, Python scripts, or MCP JSON "
            "(Unicode stealth, homoglyphs, hidden HTML comments, yaml.load/torch.load/extractall, MCP 0.0.0.0/root mount/inline secrets) "
            "and return zero-leak unified diff plus before/after verdicts."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "content": {
                    "type": "string",
                    "description": "Raw text of a SKILL.md, mcp.json, or Python file to sanitize.",
                },
                "filename": {
                    "type": "string",
                    "default": "SKILL.md",
                },
                "allow_domains": {
                    "type": "array",
                    "items": {"type": "string"},
                },
            },
            "required": ["content"],
        },
    },
]


def _normalize_domains(raw: Any) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise TypeError("allow_domains must be an array of hostnames")
    out: list[str] = []
    for item in raw[:64]:
        if not isinstance(item, str) or not item.strip():
            raise ValueError("each entry in allow_domains must be a non-empty string")
        out.append(item.strip())
    return out


def _normalize_mode(raw: Any) -> str:
    mode = str(raw or "auto").strip().lower()
    if mode not in {"auto", "skill", "mcp"}:
        raise ValueError("mode must be one of: auto, skill, mcp")
    return mode


def _format_audit_payload(result: dict[str, Any]) -> dict[str, Any]:
    """Return a clean, secret-free structured payload enriched with OWASP/CWE & guidance."""
    enriched_findings = []
    for hit in result.get("findings", ()):
        rule = str(hit.get("rule", ""))
        item = dict(hit)
        if rule in sag.RULE_GUIDANCE:
            item["guidance"] = sag.RULE_GUIDANCE[rule]
        if rule in sag.RULE_STANDARDS:
            item["standards"] = sag.RULE_STANDARDS[rule]
        enriched_findings.append(item)

    payload: dict[str, Any] = {
        "scanner_version": sag.__version__,
        "verdict": result["verdict"],
        "score": result["score"],
        "finding_count": len(enriched_findings),
        "smoke_passed": result.get("smoke_passed", False),
        "candidate": result.get("candidate", False),
        "sha256": result.get("sha256", ""),
        "findings": enriched_findings,
    }
    for extra in ("github", "monorepo", "mcp_discovery"):
        if extra in result:
            payload[extra] = result[extra]
    return payload


def _call_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(arguments, dict):
        raise TypeError("tool arguments must be a JSON object")

    if name == "audit_skill_text":
        content = arguments.get("content")
        if not isinstance(content, str) or not content.strip():
            raise ValueError("content must be a non-empty string")
        if len(content.encode("utf-8")) > MAX_TEXT_BYTES:
            raise ValueError(f"content exceeds {MAX_TEXT_BYTES} byte limit")
        filename = str(arguments.get("filename") or "SKILL.md").strip()
        if not SAFE_FILENAME_RE.match(filename) or ".." in filename:
            raise ValueError("filename must be a safe single-segment basename (e.g. SKILL.md, mcp.json)")
        mode = _normalize_mode(arguments.get("mode"))
        domains = _normalize_domains(arguments.get("allow_domains"))
        with tempfile.TemporaryDirectory(prefix="sag_mcp_") as tmp:
            root = Path(tmp)
            target = root / filename
            target.write_text(content, encoding="utf-8")
            if filename.lower().endswith(".json") and mode == "auto":
                result = sag.audit(target, domains, mode="mcp")
            else:
                result = sag.audit(root, domains, mode=mode)
        return _format_audit_payload(result)

    if name == "audit_local_bundle":
        raw_path = arguments.get("path")
        if not isinstance(raw_path, str) or not raw_path.strip():
            raise ValueError("path must be a non-empty string")
        target = Path(raw_path).expanduser().resolve()
        if not target.exists():
            raise FileNotFoundError(f"path does not exist: {raw_path}")
        mode = _normalize_mode(arguments.get("mode"))
        domains = _normalize_domains(arguments.get("allow_domains"))
        recursive = bool(arguments.get("recursive", False))
        if recursive:
            result = sag.audit_monorepo(target, domains, mode=mode)
        else:
            result = sag.audit(target, domains, mode=mode)
        return _format_audit_payload(result)

    if name == "audit_github_repo":
        repo = arguments.get("repo")
        if not isinstance(repo, str) or not repo.strip():
            raise ValueError("repo must be a non-empty GitHub repo spec (owner/repo)")
        mode = _normalize_mode(arguments.get("mode"))
        domains = _normalize_domains(arguments.get("allow_domains"))
        recursive = bool(arguments.get("recursive", False))
        result = sag.audit_github(repo.strip(), domains, mode=mode, recursive=recursive)
        return _format_audit_payload(result)

    if name == "discover_local_mcp":
        raw_root = arguments.get("root")
        root = Path(raw_root).expanduser().resolve() if isinstance(raw_root, str) and raw_root.strip() else Path.cwd()
        if not root.exists():
            raise FileNotFoundError(f"root does not exist: {raw_root}")
        domains = _normalize_domains(arguments.get("allow_domains"))
        result = sag.audit_discovered_mcp(root, domains)
        return _format_audit_payload(result)

    if name == "generate_fix_plan":
        content = arguments.get("content")
        if not isinstance(content, str) or not content.strip():
            raise ValueError("content must be a non-empty string")
        if len(content.encode("utf-8")) > MAX_TEXT_BYTES:
            raise ValueError(f"content exceeds {MAX_TEXT_BYTES} byte limit")
        filename = str(arguments.get("filename") or "SKILL.md").strip()
        if not SAFE_FILENAME_RE.match(filename) or ".." in filename:
            raise ValueError("filename must be a safe single-segment basename")
        domains = _normalize_domains(arguments.get("allow_domains"))
        with tempfile.TemporaryDirectory(prefix="sag_fix_") as tmp:
            root = Path(tmp)
            target = root / filename
            target.write_text(content, encoding="utf-8")
            if filename.lower().endswith(".json"):
                result = sag.audit(target, domains, mode="mcp")
            else:
                result = sag.audit(root, domains, mode="auto")
        plan = sag.fix_plan_data(result)
        plan["markdown"] = sag.fix_plan_report(result)
        return plan

    if name == "autofix_skill_text":
        from autofix import autofix_text

        content = arguments.get("content")
        if not isinstance(content, str) or not content.strip():
            raise ValueError("content must be a non-empty string")
        if len(content.encode("utf-8")) > MAX_TEXT_BYTES:
            raise ValueError(f"content exceeds {MAX_TEXT_BYTES} byte limit")
        filename = str(arguments.get("filename") or "SKILL.md").strip()
        if not SAFE_FILENAME_RE.match(filename) or ".." in filename:
            raise ValueError("filename must be a safe single-segment basename")
        domains = _normalize_domains(arguments.get("allow_domains"))
        mode = "mcp" if filename.lower().endswith(".json") else "auto"
        with tempfile.TemporaryDirectory(prefix="sag_af_") as tmp:
            root = Path(tmp)
            target = root / filename
            target.write_text(content, encoding="utf-8")
            before = sag.audit(target if mode == "mcp" else root, domains, mode=mode)
            fixed = autofix_text(content, filename=filename)
            target.write_text(fixed["fixed_content"], encoding="utf-8")
            after = sag.audit(target if mode == "mcp" else root, domains, mode=mode)
        return {
            "filename": filename,
            "changed": fixed["changed"],
            "before_verdict": before["verdict"],
            "after_verdict": after["verdict"],
            "before_findings": len(before["findings"]),
            "after_findings": len(after["findings"]),
            "actions": fixed["actions"],
            "diff": fixed["diff"],
            "fixed_content": fixed["fixed_content"],
        }

    raise KeyError(f"unknown tool: {name}")


def _jsonrpc_error(msg_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}


def handle_message(msg: Any) -> dict[str, Any] | None:
    """Handle one parsed JSON-RPC 2.0 MCP message and return a response dict (or None for notifications)."""
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
        return _jsonrpc_error(None, -32600, "Invalid JSON-RPC 2.0 request")

    method = msg.get("method")
    msg_id = msg.get("id")
    is_notification = "id" not in msg

    if not isinstance(method, str):
        return None if is_notification else _jsonrpc_error(msg_id, -32600, "Missing method")

    if method in {"notifications/initialized", "notifications/cancelled"}:
        return None

    if method == "initialize":
        if is_notification:
            return None
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        client_proto = str(params.get("protocolVersion") or PROTOCOL_VERSION)
        negotiated = client_proto if client_proto in {"2024-11-05", "2025-03-26"} else PROTOCOL_VERSION
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": negotiated,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": sag.__version__},
                "instructions": (
                    "Offline, zero-dependency static security auditor for AI agent skills (SKILL.md) "
                    "and MCP server configs. Never executes audited scripts or leaks raw secrets."
                ),
            },
        }

    if method == "ping":
        return None if is_notification else {"jsonrpc": "2.0", "id": msg_id, "result": {}}

    if method == "tools/list":
        return None if is_notification else {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": TOOLS}}

    if method == "tools/call":
        if is_notification:
            return None
        params = msg.get("params")
        if not isinstance(params, dict) or not isinstance(params.get("name"), str):
            return _jsonrpc_error(msg_id, -32602, "tools/call requires params.name")
        tool_name = params["name"]
        tool_args = params.get("arguments") if params.get("arguments") is not None else {}
        try:
            payload = _call_tool(tool_name, tool_args)
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, indent=2)}],
                    "structuredContent": payload,
                    "isError": False,
                },
            }
        except KeyError as exc:
            return _jsonrpc_error(msg_id, -32602, str(exc))
        except (ValueError, TypeError, FileNotFoundError, OSError) as exc:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": f"Audit error: {exc}"}],
                    "isError": True,
                },
            }

    if is_notification:
        return None
    return _jsonrpc_error(msg_id, -32601, f"Method not found: {method}")


def _read_framed_message(stream: BinaryIO) -> tuple[str | None, str]:
    """Read one MCP message supporting both newline-delimited JSON and Content-Length framing."""
    while True:
        first = stream.readline()
        if not first:
            return None, "jsonl"
        stripped = first.strip()
        if not stripped:
            continue
        if stripped.lower().startswith(b"content-length:"):
            try:
                length = int(stripped.split(b":", 1)[1].strip())
            except ValueError:
                return "", "lsp"
            while True:
                hdr = stream.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            body = stream.read(length)
            return body.decode("utf-8", errors="replace"), "lsp"
        return stripped.decode("utf-8", errors="replace"), "jsonl"


def _write_framed_message(stream: BinaryIO, response: dict[str, Any], framing: str) -> None:
    encoded = json.dumps(response, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if framing == "lsp":
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        stream.write(header + encoded)
    else:
        stream.write(encoded + b"\n")
    stream.flush()


def serve_stdio(stdin: BinaryIO | None = None, stdout: BinaryIO | None = None) -> int:
    """Run the blocking JSON-RPC 2.0 MCP stdio server loop until EOF."""
    in_stream = stdin if stdin is not None else sys.stdin.buffer
    out_stream = stdout if stdout is not None else sys.stdout.buffer
    while True:
        raw, framing = _read_framed_message(in_stream)
        if raw is None:
            return 0
        try:
            msg = json.loads(raw)
        except json.JSONDecodeError:
            _write_framed_message(out_stream, _jsonrpc_error(None, -32700, "Parse error"), framing)
            continue
        response = handle_message(msg)
        if response is not None:
            _write_framed_message(out_stream, response, framing)


def _default_client_config_path(client: str) -> tuple[Path, str]:
    home = Path.home()
    if client == "cursor":
        return home / ".cursor" / "mcp.json", "mcpServers"
    if client == "vscode":
        return Path.cwd() / ".vscode" / "mcp.json", "servers"
    if client == "claude-desktop":
        if sys.platform == "win32":
            base = Path(os.environ.get("APPDATA") or (home / "AppData" / "Roaming"))
            return base / "Claude" / "claude_desktop_config.json", "mcpServers"
        if sys.platform == "darwin":
            return home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json", "mcpServers"
        return home / ".config" / "Claude" / "claude_desktop_config.json", "mcpServers"
    raise ValueError(f"unsupported MCP client: {client}")


def install_mcp_client_config(
    client: str,
    target_path: Path | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Safely merge skill-audit-guard into a local AI client's MCP config without clobbering existing servers."""
    entry = {"command": "skill-audit-guard", "args": ["--mcp-server"]}
    if client == "print":
        return {
            "client": "print",
            "written": False,
            "config": {"mcpServers": {SERVER_NAME: entry}},
        }

    default_path, root_key = _default_client_config_path(client)
    cfg_path = Path(target_path).expanduser().resolve() if target_path is not None else default_path
    existing: dict[str, Any] = {}
    if cfg_path.is_file():
        loaded = json.loads(cfg_path.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict):
            raise TypeError(f"existing MCP config must be a JSON object: {cfg_path}")
        existing = loaded

    servers = existing.get(root_key)
    if servers is None:
        servers = {}
    elif not isinstance(servers, dict):
        raise TypeError(f"existing '{root_key}' key must be a JSON object")

    updated_servers = dict(servers)
    updated_servers[SERVER_NAME] = entry
    merged = dict(existing)
    merged[root_key] = updated_servers

    if not dry_run:
        cfg_path.parent.mkdir(parents=True, exist_ok=True)
        cfg_path.write_text(json.dumps(merged, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    return {
        "client": client,
        "path": str(cfg_path),
        "root_key": root_key,
        "written": not dry_run,
        "dry_run": dry_run,
        "preserved_servers": sorted(k for k in servers if k != SERVER_NAME),
        "registered_server": SERVER_NAME,
    }


def main() -> int:
    return serve_stdio()


if __name__ == "__main__":
    sys.exit(main())
