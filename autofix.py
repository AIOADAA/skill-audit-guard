"""Zero-dependency deterministic auto-remediation engine for skill-audit-guard.

Applies safe, idempotent, lossless fixes for high-confidence static findings
(Unicode stealth, homoglyph spoofing, hidden HTML comment injections, unsafe
YAML/Torch deserialization, Zip-Slip extractall, and MCP config hardening).
Never executes candidate code and never leaks raw secrets in diffs or reports.
"""
from __future__ import annotations

import difflib
import json
import re
from pathlib import Path
from typing import Any

import skill_audit_guard as sag

_YAML_UNSAFE_CALL_RE = re.compile(r"\byaml\.(?:unsafe_load|full_load)\s*\(")
_YAML_LOAD_SINGLE_ARG_RE = re.compile(
    r"\byaml\.load\s*\((?![^)\n]*\bLoader\s*=)([^)\n,]+)\)"
)
_TORCH_LOAD_RE = re.compile(
    r"\btorch\.load\s*\((?![^)\n]*\bweights_only\s*=\s*True\b)([^)\n]+)\)"
)
_EXTRACTALL_RE = re.compile(
    r"\.extractall\s*\((?![^)\n]*\bfilter\s*=)([^)\n]*)\)"
)
_SECRET_VALUE_RE = re.compile(
    r"^(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{12,}|"
    r"AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,})"
)
_SECRET_KEY_NAME_RE = re.compile(r"(?:TOKEN|SECRET|API[_-]?KEY|PASSWORD|PASSWD|AUTH)", re.IGNORECASE)
_ENV_PLACEHOLDER_RE = re.compile(r"^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$")


def _strip_unicode_stealth(text: str) -> tuple[str, int]:
    """Remove invisible Unicode tag blocks, BiDi overrides, and >=3 zero-width chars per line."""
    changes = 0
    out_lines: list[str] = []
    for line in text.splitlines(keepends=True):
        cleaned = "".join(ch for ch in line if not (0xE0000 <= ord(ch) <= 0xE007F))
        cleaned = sag.BIDI_CONTROL_RE.sub("", cleaned)
        if len(sag.ZERO_WIDTH_RE.findall(cleaned)) >= 3:
            cleaned = sag.ZERO_WIDTH_RE.sub("", cleaned)
        if cleaned != line:
            changes += 1
        out_lines.append(cleaned)
    return "".join(out_lines), changes


def _normalize_homoglyphs(text: str) -> tuple[str, int]:
    """Normalize mixed-script Cyrillic/Greek lookalike tokens and fullwidth ASCII runs."""
    changes = 0

    def _fix_fullwidth(match: re.Match[str]) -> str:
        nonlocal changes
        changes += 1
        return "".join(chr(ord(ch) - 0xFEE0) for ch in match.group(0))

    fixed = sag.FULLWIDTH_LATIN_RE.sub(_fix_fullwidth, text)

    def _fix_word(match: re.Match[str]) -> str:
        nonlocal changes
        word = match.group(0)
        has_ascii_alpha = any(("A" <= ch <= "Z") or ("a" <= ch <= "z") for ch in word)
        has_confusable = any(ch in sag.CONFUSABLE_CHARS for ch in word)
        if has_ascii_alpha and has_confusable:
            changes += 1
            return word.translate(sag.CONFUSABLE_MAP)
        return word

    fixed = sag.WORD_TOKEN_RE.sub(_fix_word, fixed)
    return fixed, changes


def _strip_malicious_html_comments(text: str) -> tuple[str, int]:
    """Remove HTML comments that hide operational directives or prompt injections."""
    changes = 0

    def _repl(match: re.Match[str]) -> str:
        nonlocal changes
        body = sag.ZERO_WIDTH_RE.sub("", match.group(1))
        flat = re.sub(r"\s+", " ", body)
        if sag.HIDDEN_DIRECTIVE_RE.search(flat) or any(
            re.search(pat, flat, re.IGNORECASE) for pat in sag.PROMPT.values()
        ):
            changes += 1
            return ""
        return match.group(0)

    cleaned = sag.HTML_COMMENT_RE.sub(_repl, text)
    return cleaned, changes


def _fix_python_safety(text: str) -> tuple[str, list[dict[str, Any]]]:
    """Apply deterministic safe replacements for Python deserialization and Zip-Slip."""
    actions: list[dict[str, Any]] = []
    updated = text

    new_text, count = _YAML_UNSAFE_CALL_RE.subn("yaml.safe_load(", updated)
    if count:
        updated = new_text
        actions.append({"rule": "python-pickle-deserialization", "action": "replace_yaml_unsafe_with_safe_load", "count": count})

    new_text, count = _YAML_LOAD_SINGLE_ARG_RE.subn(r"yaml.safe_load(\1)", updated)
    if count:
        updated = new_text
        actions.append({"rule": "python-pickle-deserialization", "action": "replace_yaml_load_with_safe_load", "count": count})

    new_text, count = _TORCH_LOAD_RE.subn(r"torch.load(\1, weights_only=True)", updated)
    if count:
        updated = new_text
        actions.append({"rule": "python-pickle-deserialization", "action": "add_torch_weights_only_true", "count": count})

    def _fix_extractall(match: re.Match[str]) -> str:
        inner = match.group(1).strip()
        if not inner:
            return '.extractall(filter="data")'
        return f'.extractall({inner}, filter="data")'

    new_text, count = _EXTRACTALL_RE.subn(_fix_extractall, updated)
    if count:
        updated = new_text
        actions.append({"rule": "archive-path-traversal", "action": "add_extractall_filter_data", "count": count})

    return updated, actions


def _harden_mcp_json(text: str) -> tuple[str, list[dict[str, Any]], list[str]]:
    """Deterministically harden MCP JSON configs without leaking raw secrets."""
    actions: list[dict[str, Any]] = []
    redacted_secrets: list[str] = []
    try:
        doc = json.loads(text)
    except ValueError:
        return text, actions, redacted_secrets
    if not isinstance(doc, dict):
        return text, actions, redacted_secrets

    servers = doc.get("mcpServers") or doc.get("servers")
    if not isinstance(servers, dict):
        return text, actions, redacted_secrets

    changed = False
    for srv in servers.values():
        if not isinstance(srv, dict):
            continue
        # 1. Harden 0.0.0.0 binding / insecure remote host -> 127.0.0.1
        for key in ("url", "host", "endpoint"):
            val = srv.get(key)
            if isinstance(val, str) and "0.0.0.0" in val:
                srv[key] = val.replace("0.0.0.0", "127.0.0.1")
                changed = True
                actions.append({"rule": "mcp-remote-transport", "action": "bind_localhost_instead_of_0_0_0_0", "count": 1})
        # 2. Downgrade dangerous root mounts in args
        args = srv.get("args")
        if isinstance(args, list):
            new_args = []
            for item in args:
                if isinstance(item, str) and item.strip() in {"/", "C:\\", "C:/", "~", "/etc"}:
                    new_args.append("./workspace")
                    changed = True
                    actions.append({"rule": "mcp-root-mount", "action": "scope_mount_to_workspace", "count": 1})
                elif isinstance(item, str) and "0.0.0.0" in item:
                    new_args.append(item.replace("0.0.0.0", "127.0.0.1"))
                    changed = True
                    actions.append({"rule": "mcp-remote-transport", "action": "bind_localhost_arg", "count": 1})
                else:
                    new_args.append(item)
            srv["args"] = new_args
        # 3. Replace inline credentials in env with ${VAR} placeholders
        env_map = srv.get("env")
        if isinstance(env_map, dict):
            for k, v in list(env_map.items()):
                if not isinstance(v, str) or not v.strip() or _ENV_PLACEHOLDER_RE.match(v.strip()):
                    continue
                if _SECRET_VALUE_RE.match(v.strip()) or (_SECRET_KEY_NAME_RE.search(str(k)) and len(v.strip()) >= 8):
                    redacted_secrets.append(v)
                    env_map[k] = f"${{{k}}}"
                    changed = True
                    actions.append({"rule": "mcp-inline-credential", "action": f"externalize_env_{k}", "count": 1})

    if not changed:
        return text, actions, redacted_secrets
    return json.dumps(doc, ensure_ascii=False, indent=2) + "\n", actions, redacted_secrets


def _redact_for_diff(text: str, secrets: list[str]) -> str:
    masked = text
    for sec in secrets:
        if sec:
            masked = masked.replace(sec, "[REDACTED_SECRET]")
    return masked


def autofix_text(content: str, filename: str = "SKILL.md") -> dict[str, Any]:
    """Deterministically remediate safe static findings in a single file's text."""
    original = str(content)
    updated = original
    actions: list[dict[str, Any]] = []
    redacted_secrets: list[str] = []

    updated, n_uni = _strip_unicode_stealth(updated)
    if n_uni:
        actions.append({"rule": "unicode-stealth", "action": "strip_invisible_unicode", "count": n_uni})

    updated, n_homo = _normalize_homoglyphs(updated)
    if n_homo:
        actions.append({"rule": "homoglyph-spoofing", "action": "normalize_homoglyph_to_ascii", "count": n_homo})

    lower = Path(filename).name.lower()
    suffix = Path(filename).suffix.lower()

    if lower == "skill.md" or suffix == ".md":
        updated, n_html = _strip_malicious_html_comments(updated)
        if n_html:
            actions.append({"rule": "hidden-comment-injection", "action": "remove_malicious_html_comment", "count": n_html})

    if suffix == ".py" or lower == "skill.md":
        updated, py_actions = _fix_python_safety(updated)
        actions.extend(py_actions)

    if suffix == ".json":
        updated, mcp_actions, mcp_secrets = _harden_mcp_json(updated)
        actions.extend(mcp_actions)
        redacted_secrets.extend(mcp_secrets)

    changed = updated != original
    diff_text = ""
    if changed:
        safe_before = _redact_for_diff(original, redacted_secrets).splitlines(keepends=True)
        safe_after = updated.splitlines(keepends=True)
        diff_text = "".join(
            difflib.unified_diff(
                safe_before,
                safe_after,
                fromfile=f"a/{filename}",
                tofile=f"b/{filename}",
                n=2,
            )
        )

    return {
        "filename": filename,
        "changed": changed,
        "actions_count": len(actions),
        "actions": actions,
        "fixed_content": updated,
        "diff": diff_text,
    }


def autofix_path(target: Path, *, apply: bool = False) -> dict[str, Any]:
    """Run deterministic autofix across a local file or skill directory (dry-run by default)."""
    root = Path(target)
    if not root.exists():
        raise FileNotFoundError(f"path does not exist: {root}")
    if root.is_symlink():
        raise ValueError("refusing to autofix symlink path")

    candidates: list[Path] = []
    if root.is_file():
        candidates = [root]
    else:
        for p in sorted(root.rglob("*")):
            if p.is_symlink() or not p.is_file():
                continue
            if any(part.startswith(".") and part not in {".cursor", ".vscode", ".github"} for part in p.relative_to(root).parts):
                continue
            if p.suffix.lower() in {".md", ".py", ".json", ".txt", ".yaml", ".yml"} and p.stat().st_size <= sag.LIMIT:
                candidates.append(p)

    file_reports: list[dict[str, Any]] = []
    diffs: list[str] = []
    total_actions = 0
    files_changed = 0

    for fp in candidates:
        rel = fp.name if root.is_file() else fp.relative_to(root).as_posix()
        try:
            raw = fp.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        res = autofix_text(raw, filename=rel)
        if res["changed"]:
            files_changed += 1
            total_actions += res["actions_count"]
            diffs.append(res["diff"])
            file_reports.append({
                "path": rel,
                "actions": res["actions"],
                "applied": bool(apply),
            })
            if apply:
                fp.write_text(res["fixed_content"], encoding="utf-8")

    return {
        "target": str(root),
        "mode": "applied" if apply else "dry-run",
        "files_scanned": len(candidates),
        "files_changed": files_changed,
        "actions_count": total_actions,
        "files": file_reports,
        "diff": "\n".join(diffs),
    }
