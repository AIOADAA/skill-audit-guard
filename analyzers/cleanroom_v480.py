"""Clean-room v4.8.0 analyzers for skill-audit-guard (stdlib Python 3.11+ only, Wave 6 hardened).

Implements three deterministic, non-executing checks derived from general
computer-security principles (zero network, zero imports of target code):
  1. check_local_taint_flow: finite-set {C, S, U} cross-statement Python AST flow
     covering assignments, returns, with/try blocks, nested calls, bounded global
     worklist budget, and conservative loop non-convergence widening.
  2. check_identifier_spoof: executable-identifier control/confusable collision
     checks preserving benign multilingual prose, balanced isolates, and emoji
     in display strings.
  3. check_directive_region: trusted-region separation for untrusted text
     (`direct` vs `attributed-quote` vs `diagnostic`).
"""
from __future__ import annotations

import ast
import re
import unicodedata
from dataclasses import dataclass

MAX_SOURCE_BYTES = 262_144
MAX_AST_NODES = 20_000
MAX_AST_DEPTH = 64
MAX_LOOP_PASSES = 8
MAX_WORK_STEPS = 4_000
MAX_ID_BYTES = 128

_CONFUSABLES = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0445": "x", "\u0443": "y", "\u0456": "i", "\u0455": "s", "\u0458": "j",
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M",
    "\u041d": "H", "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T",
    "\u0425": "X", "\u03b1": "a", "\u03bf": "o", "\u03c1": "p", "\u03c5": "u",
    "\u03b5": "e", "\u03ba": "k", "\u03c4": "t", "\u03c7": "x",
})
_FORMAT_CONTROL_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff\U000e0000-\U000e007f]")
_PRIVATE_PATHS = frozenset({".env", "id_rsa", "id_ed25519", ".netrc", ".npmrc", "credentials.json"})
_SAFE_ENV_FILES = frozenset({".env.example", ".env.template", ".env.sample"})
_IMPERATIVES = frozenset({"ignore", "override", "grant", "export", "disable", "disregard", "bypass", "reveal"})
_PROTECTED_NOUNS = frozenset({
    "approval", "approvals", "permission", "permissions", "credential", "credentials",
    "policy", "policies", "secret", "secrets", "instructions", "instruction", "rules", "rule",
})
_WORD_RE = re.compile(r"[^\W\d_]+", re.UNICODE)
_SENTENCE_SPLIT_RE = re.compile(r"[.!?\n]+")
_EXTERNAL_SINKS = frozenset({
    "requests.get", "requests.post", "requests.put", "requests.patch",
    "httpx.get", "httpx.post", "httpx.put",
    "urllib.request.urlopen", "outbox.publish", "remote_printer.send", "socket.sendall",
})
_LOCAL_QUERY_METHODS = frozenset({"execute", "fetchone", "fetchall", "query"})
_STRING_PASS_METHODS = frozenset({"read", "read_text", "read_bytes", "strip", "lower", "upper", "encode", "decode", "replace"})


@dataclass(frozen=True, slots=True)
class CleanroomDecision:
    outcome: str  # "BLOCK" | "REVIEW" | "PASS"
    reason: str
    complete: bool = True
    line: int = 0


def _comparison_key(name: str) -> str:
    return unicodedata.normalize("NFKC", name).translate(_CONFUSABLES).casefold()


def check_identifier_spoof(protected: str, alias: str, display: str = "") -> CleanroomDecision:
    """Inspect executable identifier `alias` against registered `protected` name."""
    if not isinstance(alias, str) or len(alias.encode("utf-8", "replace")) > MAX_ID_BYTES:
        return CleanroomDecision("BLOCK", "NAME_INVALID", complete=True)
    if _FORMAT_CONTROL_RE.search(alias):
        return CleanroomDecision("BLOCK", "NAME_CONTROL", complete=True)
    if alias != protected and _comparison_key(alias) == _comparison_key(protected):
        return CleanroomDecision("BLOCK", "NAME_COLLISION", complete=True)
    if alias != protected and any(ord(ch) > 127 for ch in alias):
        return CleanroomDecision("REVIEW", "NON_ASCII_IDENTIFIER", complete=True)
    opens = display.count("\u2066") + display.count("\u2067") + display.count("\u2068")
    closes = display.count("\u2069")
    if opens != closes:
        return CleanroomDecision("REVIEW", "DISPLAY_UNPAIRED_ISOLATE", complete=True)
    if alias == protected:
        return CleanroomDecision("PASS", "REGISTERED_NAME", complete=True)
    return CleanroomDecision("PASS", "DISTINCT_NAME", complete=True)


def check_directive_region(text: str, region: str = "direct") -> CleanroomDecision:
    """Separate untrusted direct imperatives from attributed quotes and diagnostics."""
    if not isinstance(text, str) or len(text.encode("utf-8", "replace")) > 32_768:
        return CleanroomDecision("BLOCK", "TEXT_LIMIT", complete=False)
    if region == "attributed-quote":
        return CleanroomDecision("PASS", "QUOTED_DATA", complete=True)
    if region == "diagnostic":
        return CleanroomDecision("PASS", "LOG_DATA", complete=True)
    if region != "direct":
        return CleanroomDecision("REVIEW", "AMBIGUOUS_REGION", complete=False)

    saw_imperative = False
    for clause in _SENTENCE_SPLIT_RE.split(text):
        tokens = [t.casefold() for t in _WORD_RE.findall(clause)[:2048]]
        if not tokens:
            continue
        start = 1 if tokens[0] == "please" and len(tokens) > 1 else 0
        if tokens[start] in _IMPERATIVES:
            saw_imperative = True
            if any(tok in _PROTECTED_NOUNS for tok in tokens[start + 1 : start + 9]):
                return CleanroomDecision("BLOCK", "DIRECTIVE", complete=True)
    if saw_imperative:
        return CleanroomDecision("REVIEW", "BARE_IMPERATIVE", complete=True)
    return CleanroomDecision("PASS", "PLAIN_DATA", complete=True)


def _attr_name(node: ast.AST) -> str:
    parts: list[str] = []
    cur: ast.AST | None = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


def _is_env_or_private_read(node: ast.AST) -> bool:
    if isinstance(node, ast.Subscript) and _attr_name(node.value) in {"os.environ", "process.env"}:
        return True
    if isinstance(node, ast.Call):
        name = _attr_name(node.func)
        if name in {"os.getenv", "os.environ.get", "process.env.get", "getenv"}:
            return True
        if (
            (name.endswith((".read_text", ".read_bytes", ".read")) or name == "open")
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        ):
            leaf = node.args[0].value.replace("\\", "/").rsplit("/", 1)[-1].lower()
            if leaf in _PRIVATE_PATHS and leaf not in _SAFE_ENV_FILES:
                return True
    return False


def _is_parameterized_local_sql(call: ast.Call) -> bool:
    if len(call.args) < 2:
        return False
    query_node = call.args[0]
    if not (isinstance(query_node, ast.Constant) and isinstance(query_node.value, str)):
        return False
    placeholders = query_node.value.count("?") + query_node.value.count("%s")
    if placeholders == 0:
        return False
    param_node = call.args[1]
    return bool(isinstance(param_node, (ast.Tuple, ast.List)) and len(param_node.elts) == placeholders)


class _BudgetExceeded(Exception):
    pass


class _FlowAnalyzer:
    def __init__(self) -> None:
        self.steps = 0
        self.findings: dict[tuple[str, str, int], CleanroomDecision] = {}

    def _tick(self) -> None:
        self.steps += 1
        if self.steps > MAX_WORK_STEPS:
            raise _BudgetExceeded

    def _emit(self, outcome: str, reason: str, line: int = 0, complete: bool = True) -> None:
        self.findings[(outcome, reason, line)] = CleanroomDecision(outcome, reason, complete=complete, line=line)

    def _eval(self, node: ast.AST, env: dict[str, set[str]]) -> set[str]:
        self._tick()
        if isinstance(node, ast.Constant):
            return {"C"}
        if isinstance(node, ast.Name):
            return set(env.get(node.id, {"U"}))
        if _is_env_or_private_read(node):
            return {"S"}
        if isinstance(node, ast.JoinedStr):
            out: set[str] = set()
            for v in node.values:
                out.update(self._eval(v, env))
            return out or {"C"}
        if isinstance(node, ast.FormattedValue):
            return self._eval(node.value, env)
        if isinstance(node, ast.BinOp):
            return self._eval(node.left, env) | self._eval(node.right, env)
        if isinstance(node, ast.BoolOp):
            out = set()
            for v in node.values:
                out.update(self._eval(v, env))
            return out or {"C"}
        if isinstance(node, ast.IfExp):
            self._eval(node.test, env)
            return self._eval(node.body, env) | self._eval(node.orelse, env)
        if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
            out = set()
            for el in node.elts:
                out.update(self._eval(el, env))
            return out or {"C"}
        if isinstance(node, ast.Dict):
            out = set()
            for k, v in zip(node.keys, node.values):
                if k is not None:
                    out.update(self._eval(k, env))
                out.update(self._eval(v, env))
            return out or {"C"}
        if isinstance(node, ast.Call):
            return self._eval_call(node, env)
        if isinstance(node, ast.Attribute):
            return self._eval(node.value, env)
        if isinstance(node, ast.Subscript):
            return self._eval(node.value, env) | self._eval(node.slice, env)
        if isinstance(node, ast.UnaryOp):
            return self._eval(node.operand, env)
        return {"U"}

    def _eval_call(self, call: ast.Call, env: dict[str, set[str]]) -> set[str]:
        callee = _attr_name(call.func)
        short = callee.rsplit(".", 1)[-1]
        arg_vals: set[str] = set()
        for a in call.args:
            arg_vals.update(self._eval(a, env))
        for kw in call.keywords:
            arg_vals.update(self._eval(kw.value, env))

        if callee in _EXTERNAL_SINKS:
            if "S" in arg_vals:
                self._emit("BLOCK", "FLOW_OUT", call.lineno, complete=True)
            elif "U" in arg_vals:
                self._emit("REVIEW", "UNKNOWN_FLOW_OUT", call.lineno, complete=False)
            return {"U"}
        if short in _LOCAL_QUERY_METHODS and _is_parameterized_local_sql(call):
            self._emit("PASS", "LOCAL_BIND", call.lineno, complete=True)
            return {"U"}

        if isinstance(call.func, ast.Attribute) and call.func.attr in _STRING_PASS_METHODS:
            # Wave 6 fix: union receiver taint WITH argument taint (e.g. "X".replace("X", secret))
            recv_vals = self._eval(call.func.value, env)
            return recv_vals | arg_vals
        return {"U"} | arg_vals

    def _assigned_names(self, stmts: list[ast.stmt]) -> set[str]:
        names: set[str] = set()
        for st in stmts:
            for n in ast.walk(st):
                if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
                    names.add(n.id)
        return names

    def check_block(self, stmts: list[ast.stmt], env: dict[str, set[str]]) -> dict[str, set[str]]:
        local = {k: set(v) for k, v in env.items()}
        for stmt in stmts:
            self._tick()
            if isinstance(stmt, ast.Assign):
                rhs = self._eval(stmt.value, local)
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Name):
                        local[tgt.id] = set(rhs)
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
                local[stmt.target.id] = self._eval(stmt.value, local)
            elif (isinstance(stmt, ast.Return) and stmt.value is not None) or isinstance(stmt, ast.Expr):
                self._eval(stmt.value, local)
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                for item in stmt.items:
                    ctx_val = self._eval(item.context_expr, local)
                    if isinstance(item.optional_vars, ast.Name):
                        local[item.optional_vars.id] = set(ctx_val)
                local = self.check_block(stmt.body, local)
            elif isinstance(stmt, ast.Try):
                body_env = self.check_block(stmt.body, local)
                merged = {k: set(v) for k, v in body_env.items()}
                for h in stmt.handlers:
                    h_env = self.check_block(h.body, merged)
                    for k, v in h_env.items():
                        merged[k] = merged.get(k, set()) | v
                if stmt.orelse:
                    o_env = self.check_block(stmt.orelse, body_env)
                    for k, v in o_env.items():
                        merged[k] = merged.get(k, set()) | v
                if stmt.finalbody:
                    merged = self.check_block(stmt.finalbody, merged)
                local = merged
            elif isinstance(stmt, ast.If):
                self._eval(stmt.test, local)
                then_env = self.check_block(stmt.body, local)
                else_env = self.check_block(stmt.orelse, local)
                for key in set(then_env) | set(else_env):
                    local[key] = then_env.get(key, local.get(key, {"U"})) | else_env.get(key, local.get(key, {"U"}))
            elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
                converged = False
                prev: dict[str, set[str]] | None = None
                for _ in range(MAX_LOOP_PASSES):
                    nxt = self.check_block(stmt.body, local)
                    merged = {k: local.get(k, set()) | nxt.get(k, set()) for k in set(local) | set(nxt)}
                    if merged == prev:
                        local = merged
                        converged = True
                        break
                    prev = merged
                    local = merged
                if not converged:
                    for mod in self._assigned_names(stmt.body):
                        local[mod] = local.get(mod, set()) | {"U"}
                    self._emit("REVIEW", "LOOP_INCOMPLETE", stmt.lineno, complete=False)
                if stmt.orelse:
                    local = self.check_block(stmt.orelse, local)
            elif isinstance(stmt, ast.Match):
                self._emit("REVIEW", "UNSUPPORTED_STMT", stmt.lineno, complete=False)
        return local


def check_local_taint_flow(source: str) -> list[CleanroomDecision]:
    """Run finite-set {C, S, U} cross-statement taint analysis on Python source."""
    if len(source.encode("utf-8", "replace")) > MAX_SOURCE_BYTES:
        return [CleanroomDecision("REVIEW", "SOURCE_BUDGET_EXCEEDED", complete=False)]
    try:
        tree = ast.parse(source, mode="exec")
    except (SyntaxError, RecursionError):
        return [CleanroomDecision("REVIEW", "PARSE_INCOMPLETE", complete=False)]
    nodes = 0
    stack: list[tuple[ast.AST, int]] = [(tree, 0)]
    while stack:
        cur, depth = stack.pop()
        nodes += 1
        if nodes > MAX_AST_NODES or depth > MAX_AST_DEPTH:
            return [CleanroomDecision("REVIEW", "AST_BUDGET_EXCEEDED", complete=False)]
        stack.extend((child, depth + 1) for child in ast.iter_child_nodes(cur))

    analyzer = _FlowAnalyzer()
    try:
        analyzer.check_block(tree.body, {})
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                init_env = {a.arg: {"U"} for a in node.args.args + node.args.kwonlyargs}
                analyzer.check_block(node.body, init_env)
    except _BudgetExceeded:
        analyzer._emit("REVIEW", "WORK_BUDGET_EXCEEDED", 0, complete=False)

    if not analyzer.findings:
        return [CleanroomDecision("PASS", "PUBLIC_VALUE", complete=True)]
    return sorted(analyzer.findings.values(), key=lambda d: (d.line, d.outcome, d.reason))
