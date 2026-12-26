"""Deep static analyzer for shell obfuscation, persistence, JS/TS secret-egress flows, and container/CI pinning."""
from __future__ import annotations

import re

from . import sr09_comment_guard

SHELL_OBFUSCATED_NOPipe_RE = re.compile(
    r"(?:\b(?:curl|wget|bash|sh|nc|python3?)\s*\$\{?IFS\}?|"
    r"\$\{?IFS\}?[^\n]{0,30}\b(?:curl|wget|bash|sh|nc|python3?)\b|"
    r"\$'(?:\\x[0-9a-fA-F]{2}|\\[0-7]{3}){3,}'|"
    r"\beval\s+[\"']?\$\([^)\n]+\))",
    re.IGNORECASE,
)
SHELL_OBFUSCATED_PIPE_RE = re.compile(
    r"(?:\b(?:base64\s+(?:-d|--decode)|rev|xxd\s+-r(?:\s+-p)?)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba)?sh\b|"
    r"\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:python3?|perl|node|ruby)\b)",
    re.IGNORECASE,
)
SHELL_OBFUSCATED_RE = re.compile(
    SHELL_OBFUSCATED_NOPipe_RE.pattern + "|" + SHELL_OBFUSCATED_PIPE_RE.pattern,
    re.IGNORECASE,
)

PERSISTENCE_CRON_RE = re.compile(
    r"(?:\bcrontab\s+(?:-[er]\b|-(?=\s|$)|[^-\s])|/etc/cron(?:\.d|\.daily|\.hourly|tab)\b|"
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

DOCKER_ARG_RE = re.compile(r"^\s*ARG\s+([A-Za-z_][A-Za-z0-9_]*)=(.+?)\s*$", re.IGNORECASE)
DOCKER_FROM_RE = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?([^\s]+)", re.IGNORECASE)
GH_USES_RE = re.compile(r"""^\s*(?:-\s*(?:\{\s*)?|\{\s*)?uses\s*:\s*['"]?([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([^\s#,'"}\]]+)['"]?""")


def _join_shell_continuations(text: str, is_ps: bool) -> list[tuple[int, str]]:
    raw = text.splitlines()
    if is_ps:
        return list(enumerate(raw, 1))
    out: list[tuple[int, str]] = []
    buf = ""
    start = 1
    for lineno, line in enumerate(raw, 1):
        if not buf:
            start = lineno
        combined = buf + line if buf else line
        rstripped = combined.rstrip("\r")
        if rstripped.endswith("\\"):
            bs = len(rstripped) - len(rstripped.rstrip("\\"))
            if bs % 2 == 1 and len(combined) < 32_768:
                buf = rstripped[:-1]
                continue
        out.append((start, combined))
        buf = ""
    if buf:
        out.append((start, buf))
    return out


def inspect_shell(text: str, filename: str = "run.sh"):
    """Inspect shell or PowerShell scripts for multi-stage obfuscation and scheduled/service persistence."""
    seen_obf = seen_pers = False
    is_ps = str(filename).lower().endswith((".ps1", ".psm1", ".psd1"))
    for lineno, line in _join_shell_continuations(text, is_ps):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not seen_obf and (
            SHELL_OBFUSCATED_NOPipe_RE.search(line)
            or ("|" in line and SHELL_OBFUSCATED_PIPE_RE.search(line))
        ):
            seen_obf = True
            yield "shell-obfuscated-exec", lineno, "BLOCK"
        if not seen_pers and PERSISTENCE_CRON_RE.search(line):
            seen_pers = True
            yield "persistence-cron-service", lineno, "BLOCK"
    for row in sr09_comment_guard.scan(text, filename):
        yield row["rule_id"], row["line"], "BLOCK"


JS_ASSIGN_RE = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(.+)")


def _collect_var_flow(lines: list[str], source_re: re.Pattern[str]) -> tuple[set[str], int | None]:
    """Track identifiers initialized from expressions matching source_re."""
    vars_found: set[str] = set()
    first_line: int | None = None
    for lineno, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("//"):
            continue
        if source_re.search(line):
            if first_line is None:
                first_line = lineno
            m = JS_ASSIGN_RE.search(line)
            if m and source_re.search(m.group(2)):
                vars_found.add(m.group(1))
    return vars_found, first_line


def _window_references_var(window_text: str, names: set[str]) -> bool:
    return any(re.search(rf"\b{re.escape(name)}\b", window_text) for name in names)


def inspect_js_ts(text: str):
    """Inspect JavaScript/TypeScript files for secret-egress flows and obfuscated dynamic execution.

    Distinguishes data-flow/call-window matches (BLOCK) from unrelated file-level co-occurrence.
    """
    lines = text.splitlines()
    secret_vars, secret_line = _collect_var_flow(lines, JS_SECRET_READ_RE)
    decode_vars, _decode_line = _collect_var_flow(lines, JS_DECODE_RE)

    egress_first: int | None = None
    egress_flow_line: int | None = None
    obf_flow_line: int | None = None

    for idx, line in enumerate(lines):
        lineno = idx + 1
        stripped = line.strip()
        if not stripped or stripped.startswith("//"):
            continue
        # Build a tight call-expression window (stop at statement terminator ';')
        call_lines = [line]
        if ";" not in line:
            for nxt in lines[idx + 1 : min(len(lines), idx + 6)]:
                call_lines.append(nxt)
                if ";" in nxt:
                    break
        window = "\n".join(call_lines)
        # Handle multiline callee like `fetch\n('https://...')` or `eval\n(atob(...))`
        probe = line
        if idx + 1 < len(lines) and lines[idx + 1].lstrip().startswith("("):
            probe = line.rstrip() + " " + lines[idx + 1].lstrip()
        if JS_NET_EGRESS_RE.search(probe):
            if egress_first is None:
                egress_first = lineno
            if egress_flow_line is None and (
                JS_SECRET_READ_RE.search(window) or _window_references_var(window, secret_vars)
            ):
                egress_flow_line = lineno
        if obf_flow_line is None and JS_DYNAMIC_RUN_RE.search(probe):
            call_window = "\n".join(lines[idx : min(len(lines), idx + 3)])
            if JS_DECODE_RE.search(call_window) or _window_references_var(call_window, decode_vars):
                obf_flow_line = lineno

    if egress_flow_line is not None:
        yield "js-secret-egress", egress_flow_line, "BLOCK"
    elif secret_line is not None and egress_first is not None:
        # Unlinked file-level co-occurrence: downgrade from BLOCK to WARN.
        yield "js-secret-egress", egress_first, "WARN"

    if obf_flow_line is not None:
        yield "js-obfuscated-eval", obf_flow_line, "BLOCK"


def inspect_container_and_ci(filename: str, rel_path: str, text: str):
    """Inspect Dockerfiles and bundled GitHub workflow YAML files for unpinned mutable references."""
    lower = filename.lower()
    if lower == "dockerfile" or lower.startswith("dockerfile."):
        stages: set[str] = set()
        global_args: dict[str, str] = {}
        for lineno, line in enumerate(text.splitlines(), 1):
            am = DOCKER_ARG_RE.match(line)
            if am and not stages:
                global_args[am.group(1)] = am.group(2).strip().strip("\"'")
                continue
            m = DOCKER_FROM_RE.match(line)
            if not m:
                continue
            img = m.group(1)
            # Resolve simple global ARG indirection `${BASE}` / `$BASE`
            if img.startswith("$"):
                key = img[2:-1] if img.startswith("${") and img.endswith("}") else img[1:]
                img = global_args.get(key, img)
            as_m = re.search(r"\bAS\s+([A-Za-z0-9._-]+)", line, re.IGNORECASE)
            if as_m:
                stages.add(as_m.group(1).lower())
            if img.lower() == "scratch" or img.lower() in stages or img.startswith("$"):
                continue
            if "@sha256:" in img:
                continue
            last_seg = img.rsplit("/", 1)[-1]
            if img.lower().endswith(":latest") or ":" not in last_seg:
                yield "unpinned-docker-or-action", lineno, "WARN"
    elif lower.endswith((".yml", ".yaml")) and ".github/workflows/" in rel_path.replace("\\", "/"):
        for lineno, line in enumerate(text.splitlines(), 1):
            m = GH_USES_RE.match(line)
            if not m:
                continue
            ref = m.group(2).strip().lower()
            if ref in {"main", "master", "head", "latest"}:
                yield "unpinned-docker-or-action", lineno, "WARN"
