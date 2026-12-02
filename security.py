import ast


class ASTInspector(ast.NodeVisitor):
    SAFE_BUILTINS = {
        "abs": abs, "len": len, "min": min,
        "max": max, "sum": sum, "round": round,
    }
    ALLOWED = {
        ast.Module, ast.Assign, ast.Expr, ast.Name,
        ast.Load, ast.Store, ast.Constant, ast.List,
        ast.Tuple, ast.Dict, ast.BinOp, ast.UnaryOp,
        ast.BoolOp, ast.Compare, ast.IfExp, ast.Call,
        ast.Add, ast.Sub, ast.Mult, ast.Div,
        ast.FloorDiv, ast.Mod, ast.UAdd, ast.USub,
        ast.Not, ast.And, ast.Or, ast.Eq, ast.NotEq,
        ast.Lt, ast.LtE, ast.Gt, ast.GtE,
    }

    def generic_visit(self, node):
        if type(node) not in self.ALLOWED:
            raise ValueError(
                f"Prohibited AST node: {type(node).__name__}"
            )
        super().generic_visit(node)

    def visit_Name(self, node):
        if node.id.startswith("_"):
            raise ValueError("Private names are prohibited")
        if isinstance(node.ctx, ast.Store):
            if node.id in self.SAFE_BUILTINS:
                raise ValueError("Cannot replace an approved function")
        self.generic_visit(node)

    def visit_Constant(self, node):
        if type(node.value) not in (int, float, str, bool, type(None)):
            raise ValueError("Unsupported literal")
        if isinstance(node.value, str) and len(node.value) > 4096:
            raise ValueError("String literal too large")
        if type(node.value) is int and node.value.bit_length() > 256:
            raise ValueError("Integer literal too large")
        self.generic_visit(node)

    def visit_Call(self, node):
        if not isinstance(node.func, ast.Name):
            raise ValueError("Only direct approved calls are allowed")
        if node.func.id not in self.SAFE_BUILTINS:
            raise ValueError("Function is not approved")
        if node.keywords:
            raise ValueError("Keyword arguments are prohibited")
        self.generic_visit(node)

    def inspect(self, source):
        if not isinstance(source, str):
            raise ValueError("Source must be text")
        if len(source.encode("utf-8")) > 16384:
            raise ValueError("Source exceeds size limit")
        try:
            tree = ast.parse(source, mode="exec")
            if sum(1 for _ in ast.walk(tree)) > 1000:
                raise ValueError("AST exceeds node limit")
            self.visit(tree)
            return compile(tree, "<agent>", "exec")
        except (SyntaxError, RecursionError, MemoryError) as exc:
            raise ValueError("Invalid or excessive source") from exc


def run_checked(source):
    # Invoke only inside the disposable runtime container.
    code = ASTInspector().inspect(source)
    scope = {"__builtins__": dict(ASTInspector.SAFE_BUILTINS)}
    exec(code, scope, scope)
    return {k: v for k, v in scope.items() if k != "__builtins__"}


import hashlib
import hmac
import json
import secrets
import threading
import time


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")


class ApprovalGate:
    def __init__(self, key):
        if len(key) < 32:
            raise ValueError("Use a secret key of at least 32 bytes")
        self.key = key
        self.pending = {}
        self.lock = threading.Lock()

    def issue_after_confirmation(self, action, subject):
        # Trusted service calls only after authenticated human consent.
        claims = {
            "subject": subject,
            "digest": hashlib.sha256(canonical(action)).hexdigest(),
            "expires": int(time.time()) + 120,
            "nonce": secrets.token_hex(16),
        }
        body = canonical(claims)
        signature = hmac.new(self.key, body, hashlib.sha256).hexdigest()
        with self.lock:
            self.pending[claims["nonce"]] = body
        return body.decode("utf-8"), signature

    def consume(self, action, subject, body, signature):
        try:
            if len(body) > 4096 or len(signature) != 64:
                return False
            raw = body.encode("utf-8")
            expected = hmac.new(self.key, raw, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected, signature):
                return False
            claims = json.loads(body)
            digest = hashlib.sha256(canonical(action)).hexdigest()
            if (claims["subject"] != subject
                    or claims["digest"] != digest
                    or claims["expires"] <= time.time()):
                return False
            with self.lock:
                if self.pending.get(claims["nonce"]) != raw:
                    return False
                del self.pending[claims["nonce"]]
            return True
        except (ValueError, TypeError, KeyError, UnicodeError):
            return False
