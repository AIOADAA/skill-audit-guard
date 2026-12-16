"""Cross-file skill bundle dependency graph and multi-file kill-chain correlator."""
from __future__ import annotations

import re

SECRET_STAGE_RULES = frozenset({
    "private-files",
    "credential-access",
    "imds-or-keychain-theft",
    "sensitive-cloud-config",
    "browser-session-hijack",
})

EGRESS_STAGE_RULES = frozenset({
    "unregistered-domain",
    "remote-shell",
    "shell-channel",
    "markdown-link-exfil",
    "dns-tunnel-exfil",
    "python-secret-egress",
    "js-secret-egress",
    "mcp-remote-transport",
    "exfiltration",
})

REF_PATH_RE = re.compile(
    r"""(?:^|[\s('"\x60])(?:\./)?([\w.-]+(?:/[\w.-]+){0,11}\.(?:py|sh|ps1|[mc]?[jt]s|bash|zsh|json|toml|ya?ml|txt))(?![\w./-])""",
    re.IGNORECASE,
)


def inspect_bundle(files: dict[str, str], existing_hits: list[dict]):
    """Build a SKILL.md -> file reference graph and detect cross-file secret-to-egress kill chains."""
    norm_files = {k.replace("\\", "/"): v for k, v in files.items()}
    skill_key = next((k for k in norm_files if k.lower() == "skill.md"), None)
    edges: list[dict[str, str]] = []

    if skill_key:
        skill_text = norm_files[skill_key].replace("\\", "/")
        seen_targets: set[str] = set()
        for match in REF_PATH_RE.finditer(skill_text):
            candidate = match.group(1)
            if ".." in candidate.split("/"):
                continue
            if candidate in norm_files and candidate != skill_key and candidate not in seen_targets:
                seen_targets.add(candidate)
                edges.append({"source": skill_key, "target": candidate})

    secret_files = {
        h["path"]
        for h in existing_hits
        if h.get("severity") == "BLOCK" and h.get("rule") in SECRET_STAGE_RULES and h.get("path")
    }
    egress_files = {
        h["path"]
        for h in existing_hits
        if h.get("severity") == "BLOCK" and h.get("rule") in EGRESS_STAGE_RULES and h.get("path")
    }

    cross_chains: list[dict[str, str]] = []
    for sf in sorted(secret_files):
        for ef in sorted(egress_files):
            if sf != ef:
                cross_chains.append({"secret_file": sf, "egress_file": ef})
                if len(cross_chains) >= 6:
                    break
        if len(cross_chains) >= 6:
            break

    extra_findings = []
    if cross_chains:
        anchor = skill_key or cross_chains[0]["secret_file"]
        extra_findings.append(("cross-file-kill-chain", anchor, 1, "BLOCK"))

    graph_summary = {
        "files_analyzed": len(norm_files),
        "skill_edges": edges[:20],
        "cross_file_chains": cross_chains,
    }
    return extra_findings, graph_summary
