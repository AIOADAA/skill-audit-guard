"""SR-09 text-only guard. No shell, expansion, YAML loader or external tools."""
from __future__ import annotations

import re

MAX_CHARS = 1_000_000
MAX_LINE = 32_768
_FENCE = re.compile(r"^\s*(?:>\s*)?(`{3,}|~{3,})(.*)$")
_RUN = re.compile(r"""^(\s*)(-\s+)?["']?run["']?\s*:\s*(.*)$""", re.IGNORECASE)
_BLOCK = re.compile(r"^[|>][0-9+-]{0,2}(?:\s*#.*)?$")
_IFS = re.compile(r"\$(?:\{\{\s*IFS\s*\}\}|\{IFS\}|IFS(?![A-Za-z0-9_]))")
_PIPE = re.compile(
    r"(?<![\w.-])base64[ \t]+(?:-d|--decode|-D)\b(?:[ \t]*<[ \t]*[^\s|;&()]+)?[ \t]*\|[ \t]*"
    r"(?:(?:/usr)?/bin/)?(?:sh|bash|dash|zsh|ksh|ash)\b", re.IGNORECASE)
_PIPE_END = re.compile(r"\bbase64\s+(?:-d|--decode|-D)\b(?:\s*<\s*[^\s|;&()]+)?\s*(?:\|\s*)?(?:\\\s*)?$")
_HEX = re.compile(r"(?:\\x[0-9a-fA-F]{2}){2,}")
_HEX_WORD = re.compile(r"""(?:^|[|;&(])\s*(?:\$?['"])?\\x[0-9a-fA-F]{2}[a-zA-Z]+""")
_EVAL = re.compile(
    r"""(?:(?:^|[;&|()])\s*|\b(?:then|do|command|builtin)\s+)eval"""
    r"""(?=\s+[\w$`'"\\/({.-]|\s*[\$(`'"])""")
_DYNAMIC_EVAL = re.compile(r"""(?<![\w.-])eval\s+["']?(?:[$`]|\\x)""")
_LABEL = re.compile(r"^(?:note|warning|todo|fixme)\s*:\s*", re.IGNORECASE)
_EXPLAIN = re.compile(
    r"^(?:what|why|how|avoid|never|do not|don't|prevent|mitigate|explain|"
    r"description|documentation|note|warning|beware|the|a|an|in|use|set|"
    r"unset|quote|quoting|escape|disable|this|to|shellcheck|example of)\b", re.IGNORECASE)
_DEFINITION = re.compile(
    r"^(?:is|are|refers|represents|means|expands|denotes|stands|controls|"
    r"defaults|can|may|should|must|splits|separates|contains|defines|allows|"
    r"would|will|mitigation|usage|variable|expansion|in|for|as|with|"
    r"helps|exists|values?|defaults?|works|makes|provides|does)\b", re.IGNORECASE)
_WORD_END = re.compile(r"(?:^|[\s;|&(])(?:[\w./-]+|['\"]{2})+['\"]?$")
_YAML_ESC = re.compile(r"""\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8})|([\\'"nrt ]))""")


def _decode_yaml_dq(val: str) -> str:
    """Bounded stdlib decoder for YAML double-quoted scalars (no loader)."""
    if len(val) > MAX_LINE:
        return val
    simple = {"\\": "\\", '"': '"', "'": "'", "n": "\n", "r": "\r", "t": "\t", " ": " "}

    def _sub(m: re.Match[str]) -> str:
        hx, u4, u8, ch = m.groups()
        if ch is not None:
            return simple.get(ch, m.group(0))
        code = int(hx or u4 or u8, 16)
        return chr(code) if 0 < code <= 0x10FFFF else m.group(0)

    return _YAML_ESC.sub(_sub, val)


def _join_continuations(text: str, shell_mode: bool) -> list[tuple[int, str]]:
    """Join unquoted backslash-newline shell continuations while keeping first line_no."""
    raw_lines = text.splitlines()
    if not shell_mode:
        return list(enumerate(raw_lines, 1))
    out: list[tuple[int, str]] = []
    buf = ""
    start_no = 1
    in_sq = False
    for idx, line in enumerate(raw_lines, 1):
        if len(line) > MAX_LINE:
            if buf:
                out.append((start_no, buf))
                buf = ""
                in_sq = False
            out.append((idx, line))
            continue
        if not buf:
            start_no = idx
        combined = buf + line if buf else line
        # Track single-quote state conservatively across line continuation
        in_sq = False
        esc = False
        for ch in combined:
            if esc:
                esc = False
            elif ch == "\\" and not in_sq:
                esc = True
            elif ch == "'":
                in_sq = not in_sq
        stripped_end = combined.rstrip("\r")
        if (not in_sq) and stripped_end.endswith("\\") and not _PIPE_END.search(stripped_end):
            # Count trailing backslashes; odd means active mid-token line continuation
            bs = len(stripped_end) - len(stripped_end.rstrip("\\"))
            if bs % 2 == 1 and len(combined) < MAX_LINE:
                buf = stripped_end[:-1]
                continue
        out.append((start_no, combined))
        buf = ""
    if buf:
        out.append((start_no, buf))
    return out
_MESSAGES = {
    "ifs": "IFS expansion in a command position or between command fragments",
    "pipe": "Base64 decoder output is directed to a shell",
    "hex": "Hex-escaped command fragment",
    "eval": "Shell evaluation directive in a comment or command",
}
_EVIDENCE = {"pipe": "base64 -d | sh", "hex": r"\xNN", "eval": "eval"}


def _comment(line: str) -> int:
    """Locate an unquoted shell comment, including after a command."""
    quote = ""
    escaped = False
    for i, char in enumerate(line):
        if escaped:
            escaped = False
        elif char == "\\" and quote != "'":
            escaped = True
        elif quote:
            if char == quote:
                quote = ""
        elif char in "\"'":
            quote = char
        elif char == "#" and (i == 0 or line[i - 1] in " \t;|&()"):
            return i
    return -1


def _in_single_quotes(prefix: str) -> bool:
    sq = dq = esc = False
    for ch in prefix:
        if esc:
            esc = False
        elif ch == "\\" and not sq:
            esc = True
        elif ch == "'" and not dq:
            sq = not sq
        elif ch == '"' and not sq:
            dq = not dq
    return sq


def _ifs_marker(fragment: str, code: bool) -> str | None:
    """A quoted mention or a bare English definition is insufficient."""
    for match in _IFS.finditer(fragment):
        start, end = match.span()
        before = fragment[max(0, start - 128):start]
        after = fragment[end:end + 128]
        if before.endswith(("\\", "`")):
            continue
        if before.endswith("'") and _in_single_quotes(before):
            continue
        if after[:1].isspace() and _DEFINITION.match(after.lstrip()):
            continue
        marker = "".join(match.group().split())
        attached = bool(_WORD_END.search(before))
        if attached and (code or after and not after[0].isspace()):
            return marker
        if code and not before.strip(" \t\";|&(") and (not after or after[0] not in "'\"`"):
            return marker
        if code and before.rstrip().endswith(("eval", "sh", "bash", "curl", "wget")):
            return marker
    return None


def _signal(fragment: str, code: bool, *, is_comment: bool = False) -> tuple[str, str] | None:
    s = fragment.strip(" \t#")
    if not s:
        return None
    if s.startswith("$ "):
        s = s[2:].lstrip()
    if code:
        s = _LABEL.sub("", s, count=1)
    # In executable code (not prose or comments), check high-confidence pipe before prose allowlist.
    if code and not is_comment and _PIPE.search(s):
        return "pipe", _EVIDENCE["pipe"]
    if _EXPLAIN.match(s) and not re.search(r"[|;&]\s*(?:eval\b|[a-z]+\\x)", s):
        return None
    if _PIPE.search(s):
        return "pipe", _EVIDENCE["pipe"]
    if (
        (_EVAL.search(s) or (code and _DYNAMIC_EVAL.search(s)))
        and not re.match(r"^eval\s+(?:is|can|should|means|may|must|will|in|with)\b", s, re.IGNORECASE)
    ):
        return "eval", _EVIDENCE["eval"]
    marker = _ifs_marker(s, code)
    if marker:
        return "ifs", marker
    if (code and _HEX.search(s)) or _HEX_WORD.search(s):
        return "hex", _EVIDENCE["hex"]
    return None


def scan(text: str, filename: str = "<auto>", *,
         diagnostics: list[dict] | None = None) -> list[dict]:
    """Return at most one finding per physical line, in source order.

    Pass the actual filename for prose vs shell context. Evidence consists of
    a context label and a normalized indicator, never the complete input line.
    """
    if len(text) > MAX_CHARS:
        if diagnostics is not None:
            diagnostics.append({"kind": "limit", "line": None, "reason": "character budget"})
            return []
        return [{
            "rule_id": "SR-09", "severity": "LOW", "line": 1,
            "evidence": "limit [character budget]",
            "reason": "Incomplete scan: input exceeded SR-09 character budget",
        }]
    ext = str(filename).lower().rsplit(".", 1)[-1]
    shell = ext in {"sh", "bash", "zsh", "ksh", "dash", "fish", "command"}
    yaml = ext in {"yml", "yaml"}
    auto = filename == "<auto>"
    fence = ""
    indent = None
    previous = None
    output = []
    for line_no, raw in _join_continuations(text, shell or auto):
        if len(raw) > MAX_LINE or len(output) >= 4096:
            if diagnostics is not None:
                diagnostics.append({"kind": "limit", "line": line_no,
                                    "reason": "line or finding budget"})
            else:
                output.append({
                    "rule_id": "SR-09", "severity": "LOW", "line": line_no,
                    "evidence": "limit [line budget]",
                    "reason": "Incomplete scan: line exceeded SR-09 line budget",
                })
            if len(output) >= 4096:
                break
            previous = None
            continue
        delimiter = _FENCE.match(raw)
        if delimiter:
            marks, tail = delimiter.groups()
            if not fence:
                fence = marks
            elif marks[0] == fence[0] and len(marks) >= len(fence) and not tail.strip():
                fence = ""
            indent = previous = None
            continue
        if not raw.strip():
            previous = None
            continue
        line = raw
        if indent is not None and len(raw) - len(raw.lstrip()) <= indent:
            indent = None
        context = "fence" if fence else "run" if indent is not None else "shell" if shell else ""
        run = _RUN.match(raw) if (yaml or auto or fence) else None
        if run:
            spaces, dash, line = run.groups()
            context = "run"
            if _BLOCK.fullmatch(line) or not line:
                indent = len(spaces) + len(dash or "")
            elif len(line) >= 2 and line[0] == line[-1] and line[0] in "\"'":
                quote_char = line[0]
                line = line[1:-1]
                if quote_char == '"':
                    line = _decode_yaml_dq(line)
        index = _comment(line)
        parts = []
        if index >= 0:
            parts.append((line[index + 1:], "comment"))
            line = line[:index]
        if context or auto:
            parts.append((line, context or "text"))
        pending = None
        for fragment, where in parts:
            is_code = where != "text"
            is_comment = where == "comment"
            signal = _signal(fragment, is_code, is_comment=is_comment)
            if previous and where == previous[0] and not signal:
                signal = _signal(previous[1] + " " + fragment.lstrip(), is_code, is_comment=is_comment)
            if signal:
                kind, marker = signal
                output.append({
                    "rule_id": "SR-09", "severity": "HIGH", "line": line_no,
                    "evidence": f"{where} [{marker}]", "reason": _MESSAGES[kind],
                })
                pending = None
                break
            if _PIPE_END.search(fragment):
                pending = (where, fragment.rstrip().removesuffix("\\")[-128:])
        previous = pending
    return output


scan_source = scan
scan_text = scan
scan_shell_comments = scan
analyze = scan

