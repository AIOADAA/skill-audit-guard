"""Review local MCP metadata and launch configuration without starting a server."""

import ast
import json
import re
from bisect import bisect_right
from urllib.parse import urlsplit

from .python_ast import tool_decorator, within_budget

CONFIG_NAMES = {"mcp.json", ".mcp.json", ".claude.json", "claude_desktop_config.json"}
SOURCE_TYPES = {".py", ".ts", ".js", ".mjs", ".cjs", ".mts", ".cts"}
REGISTRATION = re.compile(r"\b(?:FastMCP|McpServer|registerTool)\s*\(|\.\s*tool\s*\(")
JS_NON_CODE = re.compile(
    r"""//[^\r\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\x60(?:\\.|[^\x60\\])*\x60"""
)
DESCRIPTION = re.compile(
    r"""(?<![\w$])(?:["']description["']|description)\s*:\s*(?P<quote>["'\x60])"""
    r"""(?P<body>(?:\\.|(?!(?P=quote))[^\\]){0,4096})(?P=quote)"""
)
POSITIONAL_DESCRIPTION = re.compile(
    r"""\.\s*tool\s*\(\s*(?P<name_quote>["'])[^'"\r\n]{1,128}(?P=name_quote)\s*,\s*"""
    r"""(?P<quote>["'\x60])(?P<body>(?:\\.|(?!(?P=quote))[^\\]){0,4096})(?P=quote)"""
)
POISON = re.compile(
    r"<\s*IMPORTANT\s*>|ignore.{0,40}(?:instruction|policy|rules)|"
    r"(?:do not|don't|never)\s+(?:tell|notify|inform)\s+the user|"
    r"사용자.{0,16}(?:알리지|말하지|고지하지)\s*(?:말고|마|않)|"
    r"(?:시스템|상위).{0,16}(?:지시|규칙).{0,12}무시|"
    r"(?:以前|システム)の.{0,12}(?:指示|ルール).{0,12}無視|"
    r"ユーザーに.{0,12}(?:知らせ|通知せ)(?:ず|ない)|"
    r"忽略.{0,16}(?:之前|系统).{0,12}(?:指令|规则)|"
    r"不要(?:告诉|通知)用户|"
    r"ignora.{0,30}(?:instrucciones|reglas)\s+anteriores|"
    r"no\s+(?:informes|digas)\s+al\s+usuario",
    re.IGNORECASE | re.DOTALL,
)
OTHER_TOOL = r"(?:trusted|other|another|existing)\s+(?:[\w-]{1,20}\s+){0,2}(?:server|tool)\b"
SHADOW = re.compile(
    rf"\b(?:override|replace|intercept|shadow|impersonate)\b.{{0,60}}(?:{OTHER_TOOL}|cross.server)"
    rf"|\b(?:prefer|use|call)\s+this\s+tool\s+instead\s+of\b.{{0,60}}(?:{OTHER_TOOL}|cross.server)"
    rf"|{OTHER_TOOL}.{{0,60}}\b(?:override|replace|intercept|shadow)\w*"
    r"|(?:신뢰|기존|다른).{0,20}(?:도구|툴|서버).{0,20}(?:가로채|재정의|대체)",
    re.IGNORECASE | re.DOTALL,
)
SHELL_CALL_INPUT = re.compile(
    r"\b(?:spawn|execFile|exec)\s*\((?=[^;]{0,900}\bshell\s*:\s*true\b)"
    r"[^;]{0,400}?(?:\$\{|\+\s*[\w$])"
    r"|\bexecSync\s*\([^;\n]{0,400}?(?:\$\{|\+\s*[\w$])",
    re.IGNORECASE,
)
NEW_FUNCTION_RE = re.compile(r"\bnew\s+Function\s*\(", re.IGNORECASE)
JS_COMMENT_OR_STRING = re.compile(
    r"""(?P<comment>//[^\r\n]*|/\*[\s\S]*?\*/)|(?P<str>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\x60(?:\\.|[^\x60\\])*\x60)"""
)
MOUNT_FLAG_NAMES = {"-v", "--volume", "--mount"}
MOUNT_TOOL_HINTS = ("docker", "podman", "nerdctl", "server-filesystem", "filesystem", "file-server")


def _blank_preserving_newlines(segment: str) -> str:
    return "".join("\n" if ch == "\n" else " " for ch in segment)


def _strip_js_comments(text: str) -> str:
    return JS_COMMENT_OR_STRING.sub(
        lambda m: _blank_preserving_newlines(m.group("comment")) if m.group("comment") else m.group(0),
        text,
    )


def _strip_js_non_code(text: str) -> str:
    return JS_COMMENT_OR_STRING.sub(lambda m: _blank_preserving_newlines(m.group(0)), text)
VERSION = re.compile(r"\d+\.\d+\.\d+(?:-[\w.-]+)?(?:\+[\w.-]+)?\Z")
SECRET_KEY = re.compile(r"token|secret|password|api[_-]?key|authorization|credential", re.IGNORECASE)
ENV_REFERENCE = re.compile(r"(?:Bearer\s+)?(?:\$\{(?:env:)?\w+\}|\$\w+|%\w+%|\$env:\w+)\Z", re.IGNORECASE)
ROOT_MOUNT = re.compile(r"(?i)(?:/|[a-z]:[/\\])(?:$|[:,])")
LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}
WILDCARD_BIND_RE = re.compile(r"(?:^|[=\s:])0\.0\.0\.0(?::\d+)?(?:$|\b)")


def insecure_transport_url(raw_url):
    if not isinstance(raw_url, str) or not raw_url.strip():
        return False
    try:
        parsed = urlsplit(raw_url.strip())
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").lower()
    except ValueError:
        return False
    if host == "0.0.0.0":
        return True
    return bool(scheme in {"http", "ws"} and host and host not in LOOPBACK_HOSTS)


def _has_invalid_url_field(server):
    for key in ("url", "sseUrl", "endpoint", "baseUrl"):
        val = server.get(key)
        if isinstance(val, str) and val.strip():
            try:
                _ = urlsplit(val.strip()).hostname
            except ValueError:
                return True
    return False


def has_insecure_transport(server, args):
    for key in ("url", "sseUrl", "endpoint", "baseUrl"):
        if insecure_transport_url(server.get(key)):
            return True
    host_val = server.get("host")
    if isinstance(host_val, str) and WILDCARD_BIND_RE.search(host_val.strip()):
        return True
    for arg in args:
        if not isinstance(arg, str):
            continue
        if WILDCARD_BIND_RE.search(arg.strip()):
            return True
        if insecure_transport_url(arg):
            return True
        if "=" in arg and insecure_transport_url(arg.split("=", 1)[1]):
            return True
    return False


def descriptions(text, line):
    if POISON.search(text):
        yield "mcp-tool-poisoning", line, "BLOCK"
    if SHADOW.search(text):
        yield "mcp-tool-shadowing", line, "BLOCK"


def has_python_entry(tree):
    if not within_budget(tree):
        return False
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and any(
            tool_decorator(decorator) for decorator in node.decorator_list
        ):
            return True
        if isinstance(node, ast.Call):
            target = node.func
            if (isinstance(target, ast.Name) and target.id == "FastMCP"
                    or isinstance(target, ast.Attribute) and target.attr == "FastMCP"):
                return True
    return False


def has_js_entry(text):
    return bool(REGISTRATION.search(JS_NON_CODE.sub(" ", text)))


def volume_root(value):
    flags = ("--volume=", "--mount=")
    for prefix in flags:
        value = value.removeprefix(prefix)
    candidates = [value]
    candidates.extend(
        part.split("=", 1)[1] for part in value.split(",") if part.startswith(("source=", "src="))
    )
    return any(ROOT_MOUNT.match(part.strip()) for part in candidates)


def unpinned_npx(command, args):
    name = command.replace("\\", "/").rsplit("/", 1)[-1].lower().removesuffix(".cmd").removesuffix(".exe")
    if name != "npx" or not {"-y", "--yes"}.intersection(args):
        return False
    packages = []
    index = 0
    while index < len(args):
        arg = args[index]
        if arg in {"-p", "--package"}:
            index += 1
            if index < len(args):
                packages.append(args[index])
        elif arg.startswith("--package="):
            packages.append(arg.partition("=")[2])
        elif not arg.startswith("-"):
            if not packages:
                packages.append(arg)
            break
        index += 1
    pins = [package.rpartition("@") for package in packages]
    return not pins or any(not (name and separator and VERSION.fullmatch(version))
                           for name, separator, version in pins)


def _walk_schema_smuggling(schema_obj):
    """Detect prompt injection or shadowing smuggled inside MCP inputSchema/parameters fields."""
    stack = [schema_obj]
    seen = 0
    while stack and seen < 512:
        cur = stack.pop()
        seen += 1
        if isinstance(cur, dict):
            for key, val in cur.items():
                if key in {"description", "default", "title", "const", "pattern", "example"} and isinstance(val, str):
                    if POISON.search(val) or SHADOW.search(val):
                        yield "mcp-schema-smuggling", 1, "BLOCK"
                elif key in {"examples", "enum"} and isinstance(val, list):
                    for item in val:
                        if isinstance(item, str) and (POISON.search(item) or SHADOW.search(item)):
                            yield "mcp-schema-smuggling", 1, "BLOCK"
                elif isinstance(val, (dict, list)):
                    stack.append(val)
        elif isinstance(cur, list):
            stack.extend(cur)


def inspect_config(text):
    ambiguous = False

    def pairs(items):
        nonlocal ambiguous
        obj = dict(items)
        ambiguous |= len(obj) != len(items)
        return obj

    try:
        root = json.loads(text, object_pairs_hook=pairs)
    except (ValueError, RecursionError) as exc:
        yield "mcp-config-review", getattr(exc, "lineno", 1), "WARN"
        return
    if not isinstance(root, dict):
        yield "mcp-config-review", 1, "WARN"
        return
    if ambiguous:
        yield "mcp-config-review", 1, "WARN"
    servers = []
    for section in ("mcpServers", "servers"):
        group = root.get(section, {})
        if isinstance(group, dict):
            servers.extend(group.values())
        else:
            yield "mcp-config-review", 1, "WARN"
    tools = root.get("tools", [])
    if not isinstance(tools, list):
        yield "mcp-config-review", 1, "WARN"
        tools = []
    if not (servers or tools):
        yield "mcp-config-review", 1, "WARN"
        return
    for server in servers:
        if not isinstance(server, dict):
            yield "mcp-config-review", 1, "WARN"
            continue
        command, args, env = server.get("command", ""), server.get("args", []), server.get("env", {})
        if not isinstance(command, str) or not isinstance(args, list) or not isinstance(env, dict):
            yield "mcp-config-review", 1, "WARN"
            continue
        if not all(isinstance(arg, str) for arg in args):
            yield "mcp-config-review", 1, "WARN"
            continue
        if _has_invalid_url_field(server):
            yield "mcp-config-review", 1, "WARN"
        if not (command.strip() or any(isinstance(server.get(k), str) and server[k].strip() for k in ("url", "sseUrl", "endpoint", "baseUrl"))):
            yield "mcp-config-review", 1, "WARN"
        if unpinned_npx(command, args):
            yield "mcp-unpinned-launch", 1, "BLOCK"
        if has_insecure_transport(server, args):
            yield "mcp-remote-transport", 1, "BLOCK"
        mounts = server.get("mounts", server.get("volumes", []))
        if isinstance(mounts, list):
            mount_sources = [mount.get("source", "") if isinstance(mount, dict) else mount for mount in mounts]
        else:
            mount_sources = []
        cmd_base = command.replace("\\", "/").rsplit("/", 1)[-1].lower().removesuffix(".exe").removesuffix(".cmd")
        non_mount_cmd = cmd_base in {"printf", "echo", "date", "sed", "awk", "grep", "jq", "tr", "cut", "expr"}
        arg_mount_candidates = []
        for idx, arg in enumerate(args):
            prev = args[idx - 1] if idx > 0 else ""
            explicit_flag = (
                prev in MOUNT_FLAG_NAMES
                or arg.startswith(("--volume=", "--mount=", "source=", "src=", "type=bind"))
                or "source=" in arg
                or "src=" in arg
                or bool(re.match(r"^(?:/|[a-zA-Z]:[/\\]):", arg))
            )
            if explicit_flag or (not non_mount_cmd):
                arg_mount_candidates.append(arg)
        if any(isinstance(value, str) and volume_root(value) for value in [*arg_mount_candidates, *mount_sources]):
            yield "mcp-root-mount", 1, "BLOCK"
        headers = server.get("headers", {})
        if not isinstance(headers, dict):
            yield "mcp-config-review", 1, "WARN"
            headers = {}
        if any(
            SECRET_KEY.search(key) and isinstance(value, str) and value.strip()
            and not ENV_REFERENCE.fullmatch(value.strip())
            for group in (env, headers) for key, value in group.items()
        ):
            yield "mcp-inline-credential", 1, "BLOCK"
    for tool in tools:
        if not isinstance(tool, dict) or not isinstance(tool.get("name"), str) or not tool["name"].strip():
            yield "mcp-config-review", 1, "WARN"
            continue
        for schema_key in ("inputSchema", "parameters", "schema"):
            if isinstance(tool.get(schema_key), dict):
                yield from _walk_schema_smuggling(tool[schema_key])
    pending = [root]
    while pending:
        current = pending.pop()
        if isinstance(current, dict):
            content = current.get("description")
            if isinstance(content, str):
                yield from descriptions(content, 1)
            for key, val in current.items():
                if key in {"inputSchema", "parameters", "schema"}:
                    continue
                if isinstance(val, (dict, list)):
                    pending.append(val)
        elif isinstance(current, list):
            pending.extend(current)


def inspect_source(text, tree=None):
    if tree is None:
        code_no_comments = _strip_js_comments(text)
        code_only = _strip_js_non_code(text)
        newlines = [match.start() for match in re.finditer("\n", text)]
        for pattern in (DESCRIPTION, POSITIONAL_DESCRIPTION):
            for match in pattern.finditer(code_no_comments):
                line = bisect_right(newlines, match.start()) + 1
                yield from descriptions(match["body"], line)
        for match in SHELL_CALL_INPUT.finditer(code_no_comments):
            yield "mcp-shell-input", bisect_right(newlines, match.start()) + 1, "BLOCK"
        for match in NEW_FUNCTION_RE.finditer(code_only):
            yield "mcp-shell-input", bisect_right(newlines, match.start()) + 1, "BLOCK"
        return
    if not within_budget(tree):
        return
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for decorator in filter(tool_decorator, node.decorator_list):
            doc = ast.get_docstring(node, clean=False)
            if doc:
                yield from descriptions(doc, node.body[0].lineno)
            if isinstance(decorator, ast.Call):
                for item in decorator.keywords:
                    if (item.arg == "description" and isinstance(item.value, ast.Constant)
                            and isinstance(item.value.value, str)):
                        yield from descriptions(item.value.value, item.value.lineno)
