"""Deep static analyzer for shell obfuscation, persistence, JS/TS secret-egress flows, and container/CI pinning."""
from __future__ import annotations

import re

SHELL_OBFUSCATED_RE = re.compile(
    r"(?:\b(?:curl|wget|bash|sh|nc|python3?)\s*\$\{?IFS\}?|"
    r"\$\{?IFS\}?[^\n]{0,30}\b(?:curl|wget|bash|sh|nc|python3?)\b|"
    r"\$'(?:\\x[0-9a-fA-F]{2}|\\[0-7]{3}){3,}'|"
    r"\b(?:base64\s+(?:-d|--decode)|rev|xxd\s+-r(?:\s+-p)?)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba)?sh\b|"
    r"\beval\s+[\"']?\$\([^)\n]+\)|"
    r"\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:python3?|perl|node|ruby)\b)",
    re.IGNORECASE,
)

PERSISTENCE_CRON_RE = re.compile(
    r"(?:\bcrontab\s+(?:-[elr]|-)|/etc/cron(?:\.d|\.daily|\.hourly|tab)\b|"
    r"\bsystemctl\s+(?:enable|daemon-reload)\b|"
    r"\bschtasks\s+/create\b|"
    r"Library/LaunchAgents/|LaunchDaemons/|"
    r"stratum\+tcp://|\bxmrig\b)",
    re.IGNORECASE,
)

JS_SECRET_READ_RE = re.compile(
    r"(?:process\.env(?:\.[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASS|CRED|AUTH)[A-Z0-9_]*|\[['\"][^'\"]*(?:KEY|TOKEN|SECRET|PASS|CRED|AUTH)[^'\"]*['\"]\])|"
    r"(?:readFileSync|readFile)\s*\([^)\n]*(?:\.env|\.ssh|id_rsa|credentials|secrets?|\.aws|\.kube))",
    re.IGNORECASE,
)

JS_NET_EGRESS_RE = re.compile(
    r"(?:\bfetch\s*\(|\baxios\.(?:post|put|patch|request|get)\s*\(|\bhttps?\.request\s*\(|\bnew\s+WebSocket\s*\()",
    re.IGNORECASE,
)

JS_DECODE_RE = re.compile(
    r"(?:Buffer\.from\s*\([^)\n]+,\s*['\"](?:base64|hex)['\"]\)|"
    r"\batob\s*\(|\bString\.fromCharCode\s*\()",
    re.IGNORECASE,
)

JS_DYNAMIC_RUN_RE = re.compile(
    r"(?:\beval\s*\(|\bnew\s+Function\s*\(|\bvm\.runIn(?:New|This)?Context\s*\(|(?<![.\w])(?:exec|execSync|spawn|spawnSync)\s*\(|\b(?:cp|child_process|proc)\.(?:exec|execSync|spawn|spawnSync)\s*\()",
    re.IGNORECASE,
)

DOCKER_FROM_RE = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?([^\s]+)", re.IGNORECASE)
GH_USES_RE = re.compile(r"^\s*-?\s*uses\s*:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([^\s#]+)")


def inspect_shell(text: str):
    """Inspect shell or PowerShell scripts for multi-stage obfuscation and scheduled/service persistence."""
    seen_obf = seen_pers = False
    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not seen_obf and SHELL_OBFUSCATED_RE.search(line):
            seen_obf = True
            yield "shell-obfuscated-exec", lineno, "BLOCK"
        if not seen_pers and PERSISTENCE_CRON_RE.search(line):
            seen_pers = True
            yield "persistence-cron-service", lineno, "BLOCK"


def inspect_js_ts(text: str):
    """Inspect JavaScript/TypeScript files for cross-line secret egress and obfuscated dynamic execution."""
    secret_line = None
    egress_line = None
    decode_line = None
    dynamic_line = None
    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("//"):
            continue
        if secret_line is None and JS_SECRET_READ_RE.search(line):
            secret_line = lineno
        if egress_line is None and JS_NET_EGRESS_RE.search(line):
            egress_line = lineno
        if decode_line is None and JS_DECODE_RE.search(line):
            decode_line = lineno
        if dynamic_line is None and JS_DYNAMIC_RUN_RE.search(line):
            dynamic_line = lineno
    if secret_line is not None and egress_line is not None:
        yield "js-secret-egress", egress_line, "BLOCK"
    if decode_line is not None and dynamic_line is not None:
        yield "js-obfuscated-eval", dynamic_line, "BLOCK"


def inspect_container_and_ci(filename: str, rel_path: str, text: str):
    """Inspect Dockerfiles and bundled GitHub workflow YAML files for unpinned mutable references."""
    lower = filename.lower()
    if lower == "dockerfile" or lower.startswith("dockerfile."):
        stages: set[str] = set()
        for lineno, line in enumerate(text.splitlines(), 1):
            m = DOCKER_FROM_RE.match(line)
            if not m:
                continue
            img = m.group(1)
            as_m = re.search(r"\bAS\s+([A-Za-z0-9._-]+)", line, re.IGNORECASE)
            if as_m:
                stages.add(as_m.group(1).lower())
            if img.lower() == "scratch" or img.lower() in stages or img.startswith("$"):
                continue
            if "@sha256:" in img:
                continue
            if img.lower().endswith(":latest") or ":" not in img:
                yield "unpinned-docker-or-action", lineno, "WARN"
    elif lower.endswith((".yml", ".yaml")) and ".github/workflows/" in rel_path.replace("\\", "/"):
        for lineno, line in enumerate(text.splitlines(), 1):
            m = GH_USES_RE.match(line)
            if not m:
                continue
            ref = m.group(2).strip().lower()
            if ref in {"main", "master", "head", "latest"}:
                yield "unpinned-docker-or-action", lineno, "WARN"
