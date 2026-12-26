"""Small, non-executing Python taint pass for skill-audit-guard.

Call analyze(text, filename, diagnostics=issues). The sole parser is ast.parse.
A finding shows one witness per sink, with no literal payload or env key.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, replace
from urllib.parse import urljoin, urlsplit

MAX_CHARS = 512_000
MAX_NODES = 50_000
MAX_DEPTH = 96
MAX_STEPS = 1_000_000
_MAX_TEXT = 2048
_UNKNOWN = "\ufffd"
# Limit operator chains before entering the parser, including across continuations.
_COMPLEX = re.compile(r"[-+*/%&|^~@.(\[{\\]|\b(?:not|if|lambda|await|else)\b")
_SAFE_DOMAINS = ("example.com", "example.net", "example.org",
                 "example", "test", "invalid", "localhost")
_SAFE_ENV = {".env.example", ".env.template", ".env.sample", ".env.dist"}
_FILES = {".env", "id_rsa", "id_ed25519", ".npmrc", "credentials.json", ".netrc"}
_HTTP_METHODS = {"get", "head", "put", "post", "delete", "options", "patch",
                 "request", "send", "stream", "trace"}
_LOG_METHODS = {"log", "debug", "info", "warning", "warn", "error", "critical",
                "exception", "fatal"}
_PROCESS = {"run", "call", "Popen", "check_call", "check_output",
            "getoutput", "getstatusoutput"}
_CLIENTS = {"requests.Session", "requests.sessions.Session", "requests.session",
            "httpx.Client", "httpx.AsyncClient"}
_CONNECTIONS = {"http.client.HTTPConnection", "http.client.HTTPSConnection"}
_WRAPPERS = {"str", "repr", "bytes", "bytearray", "ascii", "format", "list", "set",
             "tuple", "dict", "base64.b64encode", "base64.urlsafe_b64encode",
             "json.dumps", "urllib.parse.urlencode", "urllib.parse.quote",
             "urllib.parse.quote_plus"}
_TRANSFORMS = {"encode", "decode", "format", "format_map", "join", "strip", "lstrip",
               "rstrip", "split", "rsplit", "splitlines", "replace", "lower", "upper",
               "read", "readline", "readlines", "hex", "getvalue", "values", "items",
               "copy"}


class _Limit(Exception):
    pass


def _parse(text: str, filename: str) -> ast.Module:
    if len(text) > MAX_CHARS:
        raise _Limit("character budget")
    # Coarse conservative prescreen. This also counts operators in comments.
    operators = 0
    for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if len(line) > 32_768:
            raise _Limit("line budget")
        line_ops = len(_COMPLEX.findall(line))
        operators += line_ops
        if operators > 16_000:
            raise _Limit("operator budget")
        if line_ops > 512:
            raise _Limit("line complexity")
    # Long chains across lines can exhaust the parser before AST depth checks.
    # Reject pathological repetition without tokenizing or evaluating the file.
    if operators > 2048:
        for op in ("+", "-", "*", "/", ".", "~", "|", "&", "^", "@", "%",
                   "not ", "lambda", " else ", "\\\n"):
            if text.count(op) > 2048:
                raise _Limit("repeated operator budget")
    tree = ast.parse(text, filename=str(filename), mode="exec")
    pending = [(tree, 0)]
    count = 0
    while pending:
        node, depth = pending.pop()
        count += 1
        if depth > MAX_DEPTH or count > MAX_NODES:
            raise _Limit("AST budget")
        pending.extend((child, depth + 1) for child in ast.iter_child_nodes(node))
    return tree


def _safe_host(target: str | None) -> bool:
    """Only a statically known authority qualifies. Never search the body or path."""
    if not target or "\\" in target or any(ord(c) < 33 for c in target):
        return False
    if target == "::1":
        return True
    try:
        url = urlsplit(target if "://" in target or target.startswith("//")
                       else "//" + target)
        if not url.netloc or "@" in url.netloc or _UNKNOWN in url.netloc:
            return False
        _ = url.port  # also rejects malformed ports
        host = (url.hostname or "").lower().removesuffix(".")
    except (ValueError, UnicodeError):
        return False
    if "[" in url.netloc or "]" in url.netloc:
        return host == "::1" and bool(re.fullmatch(r"\[::1\](?::\d+)?", url.netloc))
    if not re.fullmatch(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*", host):
        return False
    return host == "127.0.0.1" or any(
        host == d or host.endswith("." + d) for d in _SAFE_DOMAINS
    )


def _sensitive(path: str | None) -> str | None:
    if not path:
        return None
    path = path.lower().replace("\\", "/")
    if ("://" in path or path.startswith("//")) and _safe_host(path):
        return None
    parts = [part for part in path.split("/") if part and part != "."]
    if not parts or parts[-1] in _SAFE_ENV:
        return None
    if parts[-1] in _FILES:
        return parts[-1]
    if parts[-2:] == [".aws", "credentials"]:
        return ".aws/credentials"
    if ".ssh" in parts[:-1]:
        return ".ssh/*"
    return None


@dataclass(frozen=True, slots=True)
class _Value:
    # A single bounded witness avoids branch/path explosion.
    chain: tuple[str, ...] = ()
    text: str | None = None
    symbol: str = ""
    fields: dict[str | int, _Value] | None = None
    endpoint: str | None = None
    label: str = ""
    alias_id: int = 0

    def step(self, label: str) -> _Value:
        if not self.chain:
            return self
        chain = self.chain
        if len(chain) >= 23:
            chain = (chain[0], "...", *chain[-20:])
        return replace(self, chain=(*chain, label[:120]))

    def select(self, key: str | int | None) -> _Value:
        if self.fields is not None and key is not None:
            if isinstance(key, int) and key < 0 and 0 in self.fields:
                key += len(self.fields)
            value = self.fields.get(key, _EMPTY)
            if self.label:
                value = value.step(self.label)
            return value.step("lookup")
        return _Value(self.chain).step("lookup")


_EMPTY = _Value()


def _join(values, step: str) -> _Value:
    for value in values:
        if value.chain:
            return _Value(value.chain).step(step)
    return _EMPTY


def _source(name: str, node: ast.AST) -> _Value:
    return _Value((f"{name}@{node.lineno}",))


def _pack(fields, label, extra=()) -> _Value:
    flow = _join((*fields.values(), *extra), label)
    return replace(flow, fields=None if extra else fields, label=label)


def _text(parts) -> str | None:
    out = ""
    for part in parts:
        if part is None:
            part = _UNKNOWN
        if len(out) + len(part) > _MAX_TEXT:
            return None
        out += part
    return out


def _merge(a: _Value, b: _Value) -> _Value:
    if a is b:
        return a
    return _Value(a.chain or b.chain, a.text if a.text == b.text else None,
                  a.symbol if a.symbol == b.symbol else "",
                  endpoint=a.endpoint if a.endpoint == b.endpoint else None)


class _Pass:
    def __init__(self, text: str):
        self.lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        self.scope: dict[str, _Value] = {}
        self.heap: dict[int, dict[str | int, _Value]] = {}
        self.next_alias = 1
        self.results: list[dict] = []
        self.budget = MAX_STEPS

    def _new_alias(self, fields: dict[str | int, _Value]) -> int:
        aid = self.next_alias
        self.next_alias += 1
        self.heap[aid] = fields.copy()
        return aid

    def _resolve_value(self, value: _Value) -> _Value:
        if value.alias_id and value.alias_id in self.heap:
            hfields = self.heap[value.alias_id]
            flow = _join(hfields.values(), value.label or "alias")
            chain = value.chain or flow.chain
            return replace(value, chain=chain, fields=hfields)
        return value

    def charge(self, cost: int = 1):
        self.budget -= cost
        if self.budget < 0:
            raise _Limit("analysis budget")

    def report(self, node, value, sink, number, cwe):
        if not value.chain:
            return
        if len(self.results) >= 4096:
            raise _Limit("finding budget")
        # ast.col_offset measures UTF-8 bytes. Emit one-based Unicode code points.
        line = self.lines[node.lineno - 1]
        offset = node.col_offset
        if not line.isascii():
            offset = len(line.encode("utf-8")[:offset].decode("utf-8"))
        self.results.append({
            "rule_id": f"SAG-TAINT-{number:03d}",
            "severity": "HIGH" if number == 3 else "CRITICAL",
            "line": node.lineno, "col": offset + 1,
            "source": value.chain[0], "sink": sink,
            "chain": [*value.chain, sink], "cwe": f"CWE-{cwe}",
        })

    def bind(self, target, value):
        if isinstance(target, ast.Name):
            label = f"{target.id[:80]}@{target.lineno}"
            self.scope[target.id] = replace(value.step(label), label=label)
        elif isinstance(target, (ast.List, ast.Tuple)):
            for i, item in enumerate(target.elts):
                self.bind(item, value.select(i))
        elif isinstance(target, ast.Starred):
            self.bind(target.value, value)
        elif isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name):
            key = self.key(target.slice)
            base = self._resolve_value(self.expr(target.value))
            if base.alias_id and base.alias_id in self.heap and key is not None:
                self.charge(2 * len(self.heap[base.alias_id]))
                self.heap[base.alias_id][key] = value
                hfields = self.heap[base.alias_id]
                new_flow = _join(hfields.values(), "item assignment")
                self.bind(target.value, replace(
                    new_flow,
                    fields=hfields,
                    alias_id=base.alias_id,
                    label=base.label,
                ))
            elif key is not None and base.fields is not None:
                self.charge(2 * len(base.fields))
                fields = base.fields.copy()
                fields[key] = value
                aid = self._new_alias(fields)
                self.bind(target.value, replace(_pack(fields, "item assignment"), alias_id=aid))
            elif base.symbol != "os.environ":
                self.bind(target.value, _join((base, value), "item assignment"))
        else:
            self.expr(target)

    def key(self, node):
        if isinstance(node, ast.Constant) and type(node.value) in (str, int):
            return node.value
        if (isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub)
                and isinstance(node.operand, ast.Constant) and type(node.operand.value) is int):
            return -node.operand.value
        value = self.expr(node)
        return value.text if value.text and _UNKNOWN not in value.text else None

    def branches(self, blocks):
        base = self.scope
        merged = None
        for block in blocks:
            self.charge(len(base))
            self.scope = base.copy()
            self.block(block)
            if merged is None:
                merged = self.scope
            else:
                self.charge(len(merged) + len(self.scope))
                merged = {k: _merge(merged.get(k, _EMPTY), self.scope.get(k, _EMPTY))
                          for k in dict.fromkeys((*merged, *self.scope))}
        self.scope = merged if merged is not None else base

    def function(self, node):
        for item in (*node.args.defaults, *node.args.kw_defaults):
            self.expr(item)
        outer = self.scope
        self.charge(len(outer))
        # Carry module aliases, never a caller's taint into a callee.
        self.scope = {k: v for k, v in outer.items() if v.symbol and not v.chain}
        args = node.args
        for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg):
            if arg:
                self.scope[arg.arg] = _EMPTY
        if isinstance(node, ast.Lambda):
            self.expr(node.body)
        else:
            self.block(node.body)
        self.scope = outer

    def block(self, nodes):
        for node in nodes:
            self.charge()
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                for item in node.names:
                    if isinstance(node, ast.Import):
                        name = item.asname or item.name.split(".")[0]
                        ref = item.name if item.asname else name
                    else:
                        name = item.asname or item.name
                        ref = (node.module or "") + "." + item.name
                    self.scope[name] = _Value(symbol=ref)
            elif isinstance(node, ast.Assign):
                value = self.expr(node.value)
                for target in node.targets:
                    self.bind(target, value)
            elif isinstance(node, ast.AnnAssign):
                if node.value:
                    self.bind(node.target, self.expr(node.value))
            elif isinstance(node, ast.AugAssign):
                self.bind(node.target, self.binary(node.op, self.expr(node.target),
                                                    self.expr(node.value)))
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                for dec in node.decorator_list:
                    self.expr(dec)
                self.scope[node.name] = _EMPTY
                if isinstance(node, ast.ClassDef):
                    for base_expr in node.bases:
                        self.expr(base_expr)
                    for kw in node.keywords:
                        self.expr(kw.value)
                    outer = self.scope
                    self.charge(len(outer))
                    self.scope = outer.copy()
                    self.block(node.body)
                    self.scope = outer
                else:
                    self.function(node)
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    value = self.expr(item.context_expr)
                    if item.optional_vars:
                        self.bind(item.optional_vars, value)
                self.block(node.body)
            elif isinstance(node, (ast.If, ast.While)):
                self.expr(node.test)
                self.branches([node.body, node.orelse])
            elif isinstance(node, (ast.For, ast.AsyncFor)):
                value = self.expr(node.iter)
                self.bind(node.target, _Value(value.chain).step("iteration"))
                self.branches([node.body, []])
                self.block(node.orelse)
            elif isinstance(node, (ast.Try, ast.TryStar)):
                base = self.scope.copy()
                # Execute try body while collecting conservative exceptional-exit state
                # so taint written before a raise/exception stays visible in handlers.
                self.scope = base.copy()
                exc_states = [base.copy()]
                for stmt in node.body:
                    self.block([stmt])
                    exc_states.append(self.scope.copy())
                try_normal = self.scope.copy()
                # Merge handler entry conservatively from pre-try + every post-stmt state
                exc_entry = exc_states[0]
                for st in exc_states[1:]:
                    self.charge(len(exc_entry) + len(st))
                    exc_entry = {k: _merge(exc_entry.get(k, _EMPTY), st.get(k, _EMPTY))
                                 for k in dict.fromkeys((*exc_entry, *st))}
                # Normal path runs orelse
                self.scope = try_normal
                self.block(node.orelse)
                merged = self.scope.copy()
                # Each handler runs from exc_entry
                for h in node.handlers:
                    self.charge(len(exc_entry))
                    self.scope = exc_entry.copy()
                    if h.name:
                        self.scope[h.name] = _EMPTY
                    self.block(h.body)
                    self.charge(len(merged) + len(self.scope))
                    merged = {k: _merge(merged.get(k, _EMPTY), self.scope.get(k, _EMPTY))
                              for k in dict.fromkeys((*merged, *self.scope))}
                self.scope = merged
                self.block(node.finalbody)
            elif isinstance(node, ast.Match):
                self.expr(node.subject)
                for case in node.cases:
                    self.expr(case.guard)
                self.branches([[], *(case.body for case in node.cases)])
            elif isinstance(node, ast.Delete):
                for target in node.targets:
                    self.bind(target, _EMPTY)
            else:
                for child in ast.iter_child_nodes(node):
                    self.expr(child)

    def binary(self, op, left, right):
        flow = _join((left, right), type(op).__name__)
        if isinstance(op, ast.Add):
            return replace(flow, text=_text([left.text, right.text]))
        if isinstance(op, ast.Div) and left.symbol == "pathlib.Path":
            return replace(flow, text=_text([left.text, "/", right.text]),
                           symbol="pathlib.Path")
        if isinstance(op, ast.Mod) and left.text:
            return replace(flow, text=re.sub(r"%[-+.#0-9]*[srda]", _UNKNOWN, left.text))
        return flow

    def expr(self, node):
        if node is None:
            return _EMPTY
        self.charge()
        if isinstance(node, ast.Constant):
            if isinstance(node.value, str) and len(node.value) <= _MAX_TEXT:
                return _Value(text=node.value)
            return _EMPTY
        if isinstance(node, ast.Name):
            val = self.scope.get(node.id, _Value(symbol=node.id))
            return self._resolve_value(val)
        if isinstance(node, ast.Attribute):
            parent = self.expr(node.value)
            name = (parent.symbol + "." + node.attr) if parent.symbol else ""
            if name == "os.environ":
                return _Value((f"os.environ@{node.lineno}",), symbol="os.environ", endpoint=parent.endpoint)
            return _Value(parent.chain, symbol=name[:256], endpoint=parent.endpoint)
        if isinstance(node, ast.Call):
            return self.call(node)
        if isinstance(node, ast.Subscript):
            base = self.expr(node.value)
            key = self.key(node.slice)
            if base.symbol == "os.environ":
                return _source("os.environ[...]", node)
            return base.select(key)
        if isinstance(node, ast.NamedExpr):
            value = self.expr(node.value)
            self.bind(node.target, value)
            return value
        if isinstance(node, (ast.List, ast.Set, ast.Tuple)):
            fields = {i: self.expr(v) for i, v in enumerate(node.elts)}
            return _pack(fields, type(node).__name__)
        if isinstance(node, ast.Dict):
            fields, extra = {}, []
            for key, value in zip(node.keys, node.values):
                if isinstance(key, ast.Constant) and type(key.value) in (str, int):
                    fields[key.value] = self.expr(value)
                else:
                    extra.extend([self.expr(key), self.expr(value)])
            packed = _pack(fields, "dict", extra)
            if not extra:
                return replace(packed, alias_id=self._new_alias(fields))
            return packed
        if isinstance(node, ast.JoinedStr):
            values = [self.expr(v) for v in node.values]
            return replace(_join(values, "f-string"), text=_text(v.text for v in values))
        if isinstance(node, ast.FormattedValue):
            return _join((self.expr(node.value), self.expr(node.format_spec)), "format field")
        if isinstance(node, ast.BinOp):
            return self.binary(node.op, self.expr(node.left), self.expr(node.right))
        if isinstance(node, ast.IfExp):
            self.expr(node.test)
            return _merge(self.expr(node.body), self.expr(node.orelse))
        if isinstance(node, ast.BoolOp):
            is_and = isinstance(node.op, ast.And)
            values = []
            for idx, part in enumerate(node.values):
                val = self.expr(part)
                values.append(val)
                # Static short-circuit: False and (...) / True or (...) never executes later operands.
                if isinstance(part, ast.Constant):
                    if is_and and not bool(part.value):
                        return _EMPTY
                    if (not is_and) and bool(part.value):
                        return val
                if idx == 0 and len(node.values) > 1:
                    # Unknown truthiness: keep copy of pre-rhs scope to merge if rhs is skipped.
                    pre_rhs = self.scope.copy()
                    rhs_vals = [self.expr(p) for p in node.values[1:]]
                    after_rhs = self.scope
                    self.charge(len(pre_rhs) + len(after_rhs))
                    self.scope = {k: _merge(pre_rhs.get(k, _EMPTY), after_rhs.get(k, _EMPTY))
                                  for k in dict.fromkeys((*pre_rhs, *after_rhs))}
                    values.extend(rhs_vals)
                    break
            # and/or can return an operand. Only the last operand of "and"
            # can pass a truthy secret through this expression.
            if is_and:
                return values[-1]
            return _join(values, "or")
        if isinstance(node, (ast.Compare, ast.UnaryOp)):
            values = [self.expr(child) for child in ast.iter_child_nodes(node)]
            if isinstance(node, ast.Compare) or isinstance(node.op, ast.Not):
                return _EMPTY
            return _join(values, "unary")
        if isinstance(node, ast.Lambda):
            self.function(node)
            return _EMPTY
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            outer = self.scope
            self.charge(len(outer))
            self.scope = outer.copy()
            for gen in node.generators:
                value = self.expr(gen.iter)
                self.bind(gen.target, _Value(value.chain).step("iteration"))
                for condition in gen.ifs:
                    self.expr(condition)
            if isinstance(node, ast.DictComp):
                result = _join((self.expr(node.key), self.expr(node.value)), "dict comp")
            else:
                result = self.expr(node.elt)
            self.scope = outer
            return result
        if isinstance(node, (ast.Starred, ast.Await, ast.Yield, ast.YieldFrom)):
            return self.expr(node.value)
        # Visit all children even when the containing expression has no flow.
        for child in ast.iter_child_nodes(node):
            self.expr(child)
        return _EMPTY

    def call(self, node):
        func = node.func
        owner = _EMPTY
        if isinstance(func, ast.Attribute):
            owner = self.expr(func.value)
            method = func.attr
            name = (owner.symbol + "." + method) if owner.symbol else "." + method
        else:
            callee = self.expr(func)
            name = callee.symbol
            method = name.rsplit(".", 1)[-1]
        args = [self.expr(arg) for arg in node.args]
        keywords = [(kw.arg, self.expr(kw.value)) for kw in node.keywords]
        kw = dict(keywords)
        values = [*args, *(v for _, v in keywords)]

        def arg(index, key):
            return args[index] if index < len(args) else kw.get(key, _EMPTY)

        first = arg(0, "url")
        if name in {"os.getenv", "os.environ.get", "os.environ.pop"}:
            return _source(name, node)
        if name in {"bool", "builtins.bool", "len", "isinstance", "hasattr"}:
            return _EMPTY
        if name in {"Path", "pathlib.Path", "pathlib.PosixPath", "pathlib.WindowsPath",
                    "os.path.join", "os.path.expanduser"}:
            segments = []
            for part in args:
                if segments:
                    segments.append("/")
                segments.append(part.text)
            return replace(_join(values, "path"), symbol="pathlib.Path",
                           text=_text(segments))
        if name in {"Path.home", "pathlib.Path.home", "Path.cwd", "pathlib.Path.cwd"}:
            return _Value(symbol="pathlib.Path", text=_UNKNOWN)
        if owner.symbol == "pathlib.Path" and method in {"expanduser", "resolve", "absolute"}:
            return owner
        if owner.symbol == "pathlib.Path" and method == "joinpath":
            parts = [owner.text]
            for part in args:
                parts.extend(["/", part.text])
            return replace(owner, text=_text(parts))
        if name in {"open", "builtins.open", "io.open"} or (
                owner.symbol == "pathlib.Path" and method in {"open", "read_text", "read_bytes"}):
            is_path = owner.symbol == "pathlib.Path"
            path = owner if is_path else arg(0, "file")
            mode = arg(0 if is_path else 1, "mode").text
            if method == "open" and mode and "+" not in mode and any(c in mode for c in "wax"):
                return _EMPTY
            kind = _sensitive(path.text)
            if kind:
                label = "Path." + method if is_path else "open"
                return _source(f"{label}({kind})", node)
            return _EMPTY
        if name == "dict" and not args and None not in kw:
            return _pack(kw, "dict")
        if method == "get" and owner.fields is not None:
            key = first.text
            if key is not None and key not in owner.fields:
                return arg(1, "default")
            return owner.select(key)
        if name in {"logging.getLogger", "logging.Logger"}:
            return _Value(symbol="logging.Logger")
        if name in _CLIENTS:
            return _Value(symbol=name, endpoint=kw.get("base_url", _EMPTY).text)
        if name in {"socket.socket", "socket"}:
            return _Value(symbol="socket.socket")
        if name in {"urllib.request.Request", "httpx.Request", "requests.Request"}:
            pos = 0 if name == "urllib.request.Request" else 1
            return replace(_join(values, name), symbol=name, endpoint=arg(pos, "url").text)

        incoming = _join(values, "argument")
        if name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
            self.report(node, incoming, name, 2, 95)
            return _EMPTY
        if name in {"os.system", "os.popen"} or (
                name.startswith("subprocess.") and method in _PROCESS):
            self.report(node, incoming, name, 2, 78)
            return _EMPTY
        if name in {"print", "builtins.print"} or (
                name.startswith("logging.") and method in _LOG_METHODS):
            self.report(node, incoming, name, 3, 532)
            return _EMPTY

        target = None
        result = _EMPTY
        if name == "urllib.request.urlopen":
            target = first.endpoint or first.text
        elif name.startswith(("requests.", "httpx.")) and method in _HTTP_METHODS:
            url = arg(1 if method in {"request", "stream"} else 0, "url")
            if method == "send":
                url = arg(0, "request")
            target = url.endpoint or url.text
            if target and owner.endpoint:
                # Resolve HTTPX/client relative URLs (both '/path' and bare 'example.com')
                # against client base_url unless the target already has a scheme or '//'.
                if "://" not in target and not target.startswith("//"):
                    base = owner.endpoint if owner.endpoint.endswith("/") else owner.endpoint + "/"
                    target = urljoin(base, target)
            elif target and target.startswith("/") and not target.startswith("//"):
                target = owner.endpoint
        elif name in _CONNECTIONS:
            target = arg(0, "host").text
            result = _Value(symbol=name, endpoint=target)
        elif name.startswith("http.client.") and method in {
                "request", "putrequest", "putheader", "endheaders", "send", "connect"}:
            target = owner.endpoint
        elif name == "socket.create_connection" or (
                method in {"connect", "connect_ex"} and (
                    name in {"connect", "connect_ex"} or owner.symbol in {
                        "socket.socket", "socket", "s", "sock", "client_socket", "conn"})):
            address = arg(0, "address")
            target = address.select(0).text if address.fields is not None else address.text
            result = _Value(symbol="socket.socket", endpoint=target)
            if method in {"connect", "connect_ex"} and isinstance(func, ast.Attribute):
                if isinstance(func.value, ast.Name):
                    self.scope[func.value.id] = result
                result = _EMPTY
        elif (owner.symbol in {"s", "sock", "socket", "socket.socket", "client_socket", "conn"}
              and method in {"send", "sendall", "sendto"}):
            target = owner.endpoint
            if method == "sendto" and len(args) >= 2:
                target = args[-1].select(0).text
        else:
            if name in _WRAPPERS:
                return _join(values, name)
            if isinstance(func, ast.Attribute) and method in _TRANSFORMS:
                value = _join((owner, *values), "." + method)
                if method == "format" and owner.text:
                    return replace(value, text=re.sub(r"\{[^{}]*\}", _UNKNOWN, owner.text))
                return value
            return _EMPTY
        if not _safe_host(target):
            self.report(node, incoming, name, 1, 200)
        return result


def analyze(source: str, filename: str = "<skill>", *,
            diagnostics: list[dict] | None = None) -> list[dict]:
    """Scan source text without importing, reading or running the target.

    On invalid or over-budget input return [] and append a diagnostic if supplied.
    A nonempty diagnostic list means the file needs another review.
    """
    try:
        tree = _parse(source, filename)
        visitor = _Pass(source)
        visitor.block(tree.body)
        return sorted(visitor.results, key=lambda x: (x["line"], x["col"], x["rule_id"]))
    except (SyntaxError, ValueError, TypeError, OverflowError, RecursionError,
            MemoryError, _Limit) as exc:
        if diagnostics is not None:
            diagnostics.append({
                "kind": "limit" if isinstance(exc, _Limit) else type(exc).__name__,
                "line": getattr(exc, "lineno", None),
                "reason": str(exc) if isinstance(exc, _Limit) else "incomplete Python scan",
            })
        return []


analyze_source = analyze
analyze_python = analyze
scan = analyze

