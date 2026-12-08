"""Auditable exceptions for exact findings in an offline scan."""

import hashlib
import io
import json
import re
import tokenize
from pathlib import Path
from unicodedata import category

DIRECTIVE = re.compile(r"#\s*skill-audit-ignore\[([a-z][a-z0-9-]*)\]\s+reason:\s*(\S.*)")
FINGERPRINT = re.compile(r"[0-9a-f]{64}")
BASELINE_LIMIT = 1024 * 1024
HASH_COMMENT_FILES = {".sh", ".ps1", ".toml", ".yaml", ".yml", ".ini", ".cfg"}
UNSUPPRESSIBLE = {
    "unreadable-or-unsupported", "python-syntax-review", "python-analysis-limit",
    "mcp-config-review", "mcp-entry-review", "missing-instructions", "license-review",
}


def has_reason(reason):
    return isinstance(reason, str) and any(
        not char.isspace() and category(char) not in {"Cc", "Cf", "Cs"} for char in reason
    )


def load_baseline(path):
    with Path(path).open("rb") as stream:
        data = stream.read(BASELINE_LIMIT + 1)
    if len(data) > BASELINE_LIMIT:
        raise ValueError("baseline exceeds 1 MiB")
    try:
        document = json.loads(data.decode("utf-8-sig"))
    except (ValueError, RecursionError) as exc:
        raise ValueError("baseline must be a UTF-8 JSON object") from exc
    if not isinstance(document, dict) or not isinstance(document.get("findings"), list):
        raise TypeError("baseline must contain a findings array")
    approved = {}
    for entry in document["findings"]:
        if not isinstance(entry, dict):
            raise TypeError("each baseline finding must be an object")
        fingerprint = entry.get("fingerprint")
        reason = entry.get("reason", "Matched a reviewed baseline fingerprint.")
        if not isinstance(fingerprint, str) or not FINGERPRINT.fullmatch(fingerprint):
            raise ValueError("baseline finding fingerprints must be 64 lowercase hexadecimal characters")
        if not has_reason(reason):
            raise ValueError("baseline finding reason must be nonempty when supplied")
        reason = reason.strip()
        if fingerprint in approved and approved[fingerprint] != reason:
            raise ValueError("baseline contains conflicting reasons for one fingerprint")
        approved[fingerprint] = reason
    return approved


def comments(text, suffix):
    if suffix == ".py":
        lines = text.split("\n")
        try:
            for token in tokenize.generate_tokens(io.StringIO(text).readline):
                if token.type == tokenize.COMMENT:
                    line, column = token.start
                    yield line, token.string, not lines[line - 1][:column].strip()
        except (tokenize.TokenError, SyntaxError):
            return
    elif suffix in {".md", ".txt"} | HASH_COMMENT_FILES:
        for number, line in enumerate(text.splitlines(), 1):
            if match := re.search(r"(?<!\S)#\s*skill-audit-ignore\[", line):
                standalone = not line[:match.start()].strip()
                if standalone or suffix in {".md", ".txt"}:
                    yield number, line[match.start():], standalone


def apply_policy(hits, files, file_hashes, baseline, fingerprint_output, prefix):
    active, suppressed = [], []
    directives = {}
    normalized_hashes = {}
    for hit in hits:
        path, rule, line, severity = (hit[key] for key in ("path", "rule", "line", "severity"))
        if rule in UNSUPPRESSIBLE or path not in file_hashes:
            active.append(hit)
            continue
        if path not in directives:
            by_location = {}
            text = files.get(path, "")
            if "skill-audit-ignore[" in text:
                for number, comment, standalone in comments(text, Path(path).suffix.lower()):
                    match = DIRECTIVE.fullmatch(comment.rstrip())
                    if match and has_reason(match[2]):
                        target = number + 1 if standalone else number
                        by_location.setdefault((target, match[1]), (match[2].strip(), number))
            directives[path] = by_location
        inline = directives[path].get((line, rule))
        fingerprint = None
        if baseline or inline or fingerprint_output:
            identity = (prefix / path).as_posix() if prefix else path
            if path in files and path not in normalized_hashes:
                source = files[path].replace("\r\n", "\n")
                normalized_hashes[path] = hashlib.sha256(source.encode("utf-8")).hexdigest()
            payload = json.dumps(
                ["skill-audit-guard/v1", identity, rule, line, severity, normalized_hashes.get(path, file_hashes[path])],
                ensure_ascii=True,
                separators=(",", ":"),
            )
            fingerprint = hashlib.sha256(payload.encode("ascii")).hexdigest()
        if fingerprint in baseline:
            metadata = {"kind": "baseline", "reason": baseline[fingerprint]}
        elif inline:
            reason, directive_line = inline
            metadata = {"kind": "inline", "reason": reason, "directive_line": directive_line}
        else:
            active.append({**hit, "fingerprint": fingerprint} if fingerprint_output else hit)
            continue
        suppressed.append({**hit, "fingerprint": fingerprint, **metadata})
    return active, suppressed
