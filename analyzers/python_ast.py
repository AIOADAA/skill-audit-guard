"""Bounded Python AST analysis. Candidate values are never executed."""

import ast
import base64
import codecs
from dataclasses import dataclass

VALUE_LIMIT = 4096
EXECUTION_SYMBOLS = {"builtins.eval", "builtins.exec", "builtins.__import__", "os.system"}
BUILTINS = {"getattr", "chr", "open", "str", "bytes"} | {
    name.removeprefix("builtins.") for name in EXECUTION_SYMBOLS if name.startswith("builtins.")
}
PROCESS_METHODS = {"run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput"}
PROCESS_MODULE = "subprocess"
NETWORK_METHODS = {
    "requests": {"request", "get", "post", "put", "patch", "delete", "head", "send"},
    "socket": {"send", "sendall", "sendto", "sendmsg"},
    "urllib.request": {"urlopen", "urlretrieve"},
    "http.client": {"request", "send", "putheader"},
}
CONSTRUCTORS = {
    "requests.Session": "requests",
    "requests.session": "requests",
    "socket.socket": "socket",
    "socket.create_connection": "socket",
    "http.client.HTTPConnection": "http.client",
    "http.client.HTTPSConnection": "http.client",
}
DECODERS = {"base64.b64decode", "base64.standard_b64decode", "base64.urlsafe_b64decode"}
SAFE_CODECS = {"rot_13", "rot13", "hex", "hex_codec", "base64", "base64_codec", "utf-8", "utf8", "ascii"}


@dataclass(frozen=True)
class Fact:
    symbol: str = ""
    literal: str | bytes | int | None = None
    secret: bool = False
    tool_input: bool = False
    indirect: bool = False


UNKNOWN = Fact()


def sensitive_path(value):
    if not isinstance(value, str):
        return False
    names = value.lower().replace("\\", "/").split("/")
    return any(
        name in {".env", ".ssh", ".aws"} or (name.startswith(".env.") and name != ".env.example")
        for name in names
    )


def tool_decorator(node):
    target = node.func if isinstance(node, ast.Call) else node
    return isinstance(target, ast.Attribute) and target.attr == "tool" or (
        isinstance(target, ast.Name) and target.id == "tool"
    )


def within_budget(tree):
    pending = [(tree, 0)]
    nodes = 0
    while pending:
        node, depth = pending.pop()
        nodes += 1
        if nodes > 20_000 or depth > 64:
            return False
        pending.extend((child, depth + 1) for child in ast.iter_child_nodes(node))
    return True


def fold_call(symbol, receiver, args):
    first = args[0] if args else None
    try:
        if symbol == "builtins.chr" and type(first) is int:
            return chr(first)
        if symbol in DECODERS and isinstance(first, (str, bytes)):
            decoder = base64.urlsafe_b64decode if symbol.endswith("urlsafe_b64decode") else base64.b64decode
            return decoder(first)
        if symbol == "codecs.decode" and len(args) > 1 and isinstance(first, (str, bytes)) and args[1] in SAFE_CODECS:
            return codecs.decode(first, args[1])
        if isinstance(receiver, bytes) and symbol == ".decode" and first in {None, "utf-8", "utf8", "ascii"}:
            return receiver.decode(first or "utf-8")
    except (ValueError, TypeError, LookupError):
        return None
    return None


class Analyzer(ast.NodeVisitor):
    def __init__(self, mcp=False):
        self.mcp = mcp
        self.bindings = {}
        self.hits = set()

    def value(self, node):
        if node is None:
            return UNKNOWN
        if isinstance(node, ast.Name):
            fallback = Fact(symbol=f"builtins.{node.id}") if node.id in BUILTINS else UNKNOWN
            return self.bindings.get(node.id, fallback)
        if isinstance(node, ast.Constant):
            value = node.value
            if type(value) is int or isinstance(value, (str, bytes)) and len(value) <= VALUE_LIMIT:
                return Fact(literal=value)
            return UNKNOWN
        if isinstance(node, ast.Attribute):
            return self.attribute(self.value(node.value), node.attr)
        if isinstance(node, ast.Subscript):
            base = self.value(node.value)
            literal = None
            if isinstance(base.literal, (str, bytes)) and isinstance(node.slice, ast.Slice):
                parts = (node.slice.lower, node.slice.upper, node.slice.step)
                bounds = [self.value(part).literal for part in parts]
                if bounds[2] != 0 and all(
                    part is None or type(bound) is int for part, bound in zip(parts, bounds, strict=True)
                ):
                    literal = base.literal[slice(*bounds)]
            elif isinstance(base.literal, (str, bytes)):
                index = self.value(node.slice).literal
                if type(index) is int and -len(base.literal) <= index < len(base.literal):
                    literal = base.literal[index]
            return Fact(literal=literal, secret=base.secret, tool_input=base.tool_input)
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
            operand = self.value(node.operand)
            if type(operand.literal) is int:
                return Fact(literal=-operand.literal if isinstance(node.op, ast.USub) else operand.literal)
            return operand
        if isinstance(node, ast.BinOp):
            return self.binary(node.op, self.value(node.left), self.value(node.right))
        if isinstance(node, ast.Call):
            return self.call_value(node)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set, ast.Dict, ast.JoinedStr, ast.FormattedValue, ast.IfExp)):
            values = [self.value(child) for child in ast.iter_child_nodes(node)]
            return Fact(secret=any(f.secret for f in values), tool_input=any(f.tool_input for f in values))
        return UNKNOWN

    @staticmethod
    def attribute(base, member):
        symbol = f"{base.symbol}.{member}"
        return Fact(symbol, secret=base.secret or symbol == "os.environ",
                    tool_input=base.tool_input, indirect=base.indirect)

    @staticmethod
    def binary(operator, left, right):
        a, b = left.literal, right.literal
        value = None
        if (isinstance(operator, ast.Add) and isinstance(a, (str, bytes))
                and type(a) is type(b) and len(a) + len(b) <= VALUE_LIMIT):
            value = a + b
        elif isinstance(operator, ast.Div) and isinstance(a, str) and isinstance(b, str) and len(a) + len(b) < VALUE_LIMIT:
            value = f"{a}/{b}"
        return Fact(literal=value, secret=left.secret or right.secret, tool_input=left.tool_input or right.tool_input)

    def call_parts(self, node):
        if isinstance(node.func, ast.Attribute):
            bound = self.value(node.func.value)
            target = self.attribute(bound, node.func.attr)
        else:
            bound = UNKNOWN
            target = self.value(node.func)
        args = [self.value(arg) for arg in node.args]
        keywords = {arg.arg: self.value(arg.value) for arg in node.keywords}
        return target, bound, args, keywords

    def call_value(self, node):
        target, bound, args, keywords = self.call_parts(node)
        symbol = target.symbol
        literals = [arg.literal for arg in args]
        first = literals[0] if literals else None
        if symbol == "builtins.getattr" and len(args) >= 2 and args[0].symbol and isinstance(literals[1], str):
            member = literals[1]
            if member.isidentifier():
                return Fact(f"{args[0].symbol}.{member}", secret=args[0].secret, indirect=True)
        if symbol in {"builtins.__import__", "importlib.import_module"} and isinstance(first, str):
            return Fact(first, indirect=True)
        if symbol in CONSTRUCTORS:
            return Fact(CONSTRUCTORS[symbol])
        if symbol in {"pathlib.Path", "pathlib.PurePath", "os.path.expanduser"}:
            return Fact(literal=first, secret=any(arg.secret for arg in args))
        if symbol == "pathlib.Path.home":
            return Fact(literal="~")
        if (symbol == "os.path.join" and literals and all(isinstance(part, str) for part in literals)
                and sum(map(len, literals)) + len(literals) <= VALUE_LIMIT):
            return Fact(literal="/".join(literals))
        if symbol == ".expanduser":
            return bound
        value = fold_call(symbol, bound.literal, literals)
        incoming = [bound, *args, *keywords.values()]
        secret = (
            symbol in {"os.getenv", "os.environ.get", "os.environ.copy"}
            or symbol == "dotenv.dotenv_values" and (not args or sensitive_path(first))
            or symbol in {"builtins.open", "io.open"} and sensitive_path(first)
            or symbol in {".open", ".read_text", ".read_bytes"} and sensitive_path(bound.literal)
            or any(arg.secret for arg in incoming)
        )
        return Fact(literal=value, secret=secret, tool_input=any(arg.tool_input for arg in incoming))

    def visit_Import(self, node):
        for item in node.names:
            head = item.name.split(".")[0]
            self.bindings[item.asname or head] = Fact(item.name if item.asname else head)

    def visit_ImportFrom(self, node):
        for item in node.names:
            if node.module and not node.level:
                self.bindings[item.asname or item.name] = Fact(f"{node.module}.{item.name}")

    def visit_NamedExpr(self, node):
        self.visit(node.value)
        self.bind(node.target, self.value(node.value))

    def visit_Assign(self, node):
        # Snapshot RHS elements before binding, including parallel swaps.
        if len(node.targets) == 1 and isinstance(node.value, (ast.Tuple, ast.List)):
            target = node.targets[0]
            if (isinstance(target, (ast.Tuple, ast.List))
                    and len(target.elts) == len(node.value.elts)
                    and all(isinstance(t, ast.Name) for t in target.elts)
                    and all(isinstance(t, (ast.Name, ast.Constant)) for t in node.value.elts)):
                values = [self.value(t) for t in node.value.elts]
                for t, fact in zip(target.elts, values):
                    self.bind(t, fact)
                return
        self.visit(node.value)
        fact = self.value(node.value)
        for target in node.targets:
            self.bind(target, fact)

    def visit_AnnAssign(self, node):
        self.generic_visit(node)
        if node.value is not None:
            self.bind(node.target, self.value(node.value))

    def visit_AugAssign(self, node):
        self.generic_visit(node)
        self.bind(node.target, self.binary(node.op, self.value(node.target), self.value(node.value)))

    def bind(self, node, fact):
        if isinstance(node, ast.Name):
            self.bindings[node.id] = fact
        elif isinstance(node, (ast.Tuple, ast.List)):
            for target in node.elts:
                self.bind(target, Fact(secret=fact.secret, tool_input=fact.tool_input))

    def visit_With(self, node):
        for item in node.items:
            self.visit(item.context_expr)
            self.bind(item.optional_vars, self.value(item.context_expr))
        self.visit_body(node.body)

    visit_AsyncWith = visit_With

    def visit_If(self, node):
        self.visit(node.test)
        initial = self.bindings.copy()
        self.visit_body(node.body)
        left = self.bindings
        self.bindings = initial
        self.visit_body(node.orelse)
        for name in left.keys() | self.bindings.keys():
            a, b = left.get(name, UNKNOWN), self.bindings.get(name, UNKNOWN)
            self.bindings[name] = a if a == b else Fact(
                secret=a.secret or b.secret, tool_input=a.tool_input or b.tool_input,
            )

    def visit_FunctionDef(self, node):
        for decorator in node.decorator_list:
            self.visit(decorator)
        self.visit(node.args)
        if node.returns is not None:
            self.visit(node.returns)
        self.visit_body(getattr(node, "type_params", ()))
        outer = self.bindings
        self.bindings = outer.copy()
        is_tool = self.mcp and any(tool_decorator(dec) for dec in node.decorator_list)
        parameters = [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs,
                      node.args.vararg, node.args.kwarg]
        for param in parameters:
            if param is not None:
                self.bindings[param.arg] = Fact(tool_input=is_tool)
        self.visit_body(node.body)
        self.bindings = outer
        self.bindings[node.name] = UNKNOWN

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_body(self, statements):
        for stmt in statements:
            self.visit(stmt)

    def visit_Call(self, node):
        target, _, args, keywords = self.call_parts(node)
        parent, _, method = target.symbol.rpartition(".")
        shell = any(item.arg == "shell" and isinstance(item.value, ast.Constant)
                    and item.value.value is True for item in node.keywords)
        process = parent == PROCESS_MODULE and method in PROCESS_METHODS
        if target.symbol in EXECUTION_SYMBOLS or target.indirect and process:
            self.hits.add(("python-dynamic-call", node.lineno, "BLOCK"))
        if target.symbol in {"builtins.__import__", "importlib.import_module"} and (
            not node.args or not isinstance(node.args[0], ast.Constant)
        ):
            self.hits.add(("python-dynamic-call", node.lineno, "BLOCK"))
        data = [*args, *keywords.values()]
        if method in NETWORK_METHODS.get(parent, ()) and any(arg.secret for arg in data):
            self.hits.add(("python-secret-egress", node.lineno, "BLOCK"))
        if self.mcp and (target.symbol == "os.system" or process and shell) and any(
            arg.tool_input for arg in data
        ):
            self.hits.add(("mcp-shell-input", node.lineno, "BLOCK"))
        if method in {"system", "Popen"}:
            self.hits.add(("process-input-review", node.lineno, "WARN"))
        self.generic_visit(node)


def inspect(tree, *, mcp=False):
    if not within_budget(tree):
        return [("python-analysis-limit", 1, "WARN")]
    analyzer = Analyzer(mcp)
    analyzer.visit(tree)
    # Keep the first line first, so evidence remains stable across runs.
    return sorted(analyzer.hits, key=lambda hit: (hit[1], hit[0]))
