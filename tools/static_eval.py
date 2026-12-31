"""Bộ tính tĩnh cho mã Python bị giấu: tính giá trị của biểu thức như `exec(zlib.decompress(b64decode(x[::-1])))` mà KHÔNG chạy mã.

Chỉ đi trên cây cú pháp (AST) và chỉ biết một danh sách phép tính thuần dữ liệu: ghép chuỗi, xor, chr/ord, base64/hex,
giải nén, Fernet, hàm và lambda nhỏ do mẫu tự định nghĩa. Gặp phép khác (gọi mạng, mở file, import...) thì ném `Unsupported`.

AN TOÀN: không dùng exec/eval/import với nội dung của mẫu; marshal chỉ trả bytes thô, không nạp. Có giới hạn số bước, độ sâu,
kích thước và thời gian nên mẫu cố tình tính rất lâu cũng dừng.
"""

from __future__ import annotations

import ast
import base64
import binascii
import bz2
import codecs
import gzip
import hashlib
import io
import lzma
import re
import time
import warnings
import zlib
from collections.abc import Iterator

MAX_STEPS = 4_000_000
MAX_DEPTH = 150
MAX_SIZE = 8 * 1024 * 1024
RUNNERS = {"exec", "eval", "builtins.exec", "builtins.eval"}
_CODECS = {"rot13", "rot_13", "hex", "base64", "utf-8", "utf8", "latin1", "latin-1", "ascii", "cp1026", "cp037", "utf-16", "utf-16-le"}
_METHODS = {"encode", "join", "replace", "strip", "lstrip", "rstrip", "split", "lower", "upper", "hex", "get", "index", "find",
            "swapcase", "startswith", "endswith", "items", "keys", "values", "translate"}


class Unsupported(Exception):
    """Biểu thức có phép tính ngoài danh sách cho phép hoặc vượt giới hạn."""


class _Return(Exception):
    def __init__(self, value: object) -> None:
        self.value = value


class Marshal(bytes):
    """Kết quả marshal.loads: giữ bytes thô để tìm chuỗi, không nạp thành mã."""


class _Lambda:
    def __init__(self, node: ast.Lambda | ast.FunctionDef, scope: dict) -> None:
        self.node, self.scope = node, scope


def _b64(v: object) -> bytes:
    b = v.encode("latin1") if isinstance(v, str) else bytes(v)      # type: ignore[call-overload]
    b = re.sub(rb"\s", b"", b).replace(b"-", b"+").replace(b"_", b"/")
    return base64.b64decode(b + b"=" * (-len(b) % 4))


def _inflate(kind: str, data: bytes) -> bytes:
    """Giải nén có chặn kích thước (bom nén)."""
    if kind == "zlib":
        d = zlib.decompressobj()
        out = d.decompress(data, MAX_SIZE + 1)
    else:
        opener = {"gzip": gzip.GzipFile, "bz2": bz2.BZ2File, "lzma": lzma.LZMAFile}[kind]
        with (opener(fileobj=io.BytesIO(data)) if kind == "gzip" else opener(io.BytesIO(data))) as f:     # type: ignore[operator]
            out = f.read(MAX_SIZE + 1)
    if len(out) > MAX_SIZE:
        raise Unsupported("kết quả giải nén quá lớn")
    return out


def dotted(n: ast.AST) -> str:
    """Tên có dấu chấm của một lời gọi: requests.post, __import__('os').system -> os.system."""
    if isinstance(n, ast.Name):
        return n.id
    if isinstance(n, ast.Attribute):
        return dotted(n.value) + "." + n.attr
    if isinstance(n, ast.Call):
        if isinstance(n.func, ast.Name) and n.func.id == "__import__" and n.args and isinstance(n.args[0], ast.Constant):
            return str(n.args[0].value)
        return dotted(n.func) + "()"
    return "?"


def _has_yield(n: ast.AST) -> bool:
    """Hàm này là hàm sinh? Không tính `yield` của hàm khai báo lồng bên trong."""
    return any(isinstance(c, (ast.Yield, ast.YieldFrom)) or not isinstance(c, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)) and _has_yield(c)
               for c in ast.iter_child_nodes(n))


def parse(source: str) -> ast.Module | None:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None


class Evaluator:
    def __init__(self, tree: ast.AST, parent: Evaluator | None = None, deadline: float | None = None) -> None:
        self.steps = 0
        self.deadline = deadline if deadline is not None else time.monotonic() + 20
        self.vars: dict[str, object] = dict(parent.vars) if parent else {}
        self.funcs: dict[str, ast.FunctionDef] = dict(parent.funcs) if parent else {}
        self.alias: dict[str, str] = dict(parent.alias) if parent else {}
        seen: set[str] = set()
        changed = {n.target.id for n in ast.walk(tree) if isinstance(n, ast.AugAssign) and isinstance(n.target, ast.Name)}
        for n in ast.walk(tree):
            if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
                name, v = n.targets[0].id, n.value
                if name in seen:
                    continue
                seen.add(name)
                if name in changed:                     # giá trị đổi dần (s += ...): phải chạy tuần tự, xem run_before
                    self.vars.pop(name, None)
                elif isinstance(v, ast.Name) and v.id in ("exec", "eval", "chr", "ord") or isinstance(v, ast.Attribute) and "?" not in dotted(v) \
                        or isinstance(v, ast.Call) and dotted(v.func) == "__import__":
                    self.alias[name] = dotted(v)        # e = exec; z = __import__('zlib')
                else:
                    self.vars[name] = v
            elif isinstance(n, ast.FunctionDef):
                self.funcs[n.name] = n
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                for a in n.names:
                    self.alias[a.asname or a.name] = a.name
            elif isinstance(n, ast.ImportFrom):
                for a in n.names:
                    self.alias[a.asname or a.name] = f"{n.module}.{a.name}"

    def name(self, f: ast.AST) -> str:
        """Tên đầy đủ sau khi thay bí danh import (from base64 import b64decode as d -> base64.b64decode)."""
        head, _, tail = dotted(f).partition(".")
        return self.alias.get(head, head) + ("." + tail if tail else "")

    def run_before(self, body: list[ast.stmt], line: int) -> dict:
        """Tính tuần tự các phép gán và vòng lặp đứng trước `line` trong cùng một thân hàm hoặc module, bỏ qua câu lệnh không
        tính được. Trả biến cục bộ. Dùng cho mã ghép chuỗi dần trong vòng lặp rồi mới exec."""
        loc: dict = {}
        self.steps = 0
        for st in body:
            if st.lineno >= line:
                break
            if isinstance(st, (ast.Assign, ast.AugAssign, ast.For, ast.While)):
                try:
                    for _ in self._body([st], loc, 1):
                        pass
                except (Exception, RecursionError):
                    if self.steps > MAX_STEPS:
                        break
        return loc

    def value(self, node: ast.AST, loc: dict | None = None) -> object:
        """Giá trị của biểu thức; ném Unsupported khi không tính được."""
        self.steps = 0
        try:
            return self._ev(node, loc or {}, 0)
        except Unsupported:
            raise
        except (Exception, RecursionError) as e:        # dữ liệu méo do mẫu đặt
            raise Unsupported(f"{type(e).__name__}: {e}"[:120]) from None

    def _tick(self, depth: int) -> None:
        self.steps += 1
        if self.steps > MAX_STEPS or depth > MAX_DEPTH or (self.steps % 5000 == 0 and time.monotonic() > self.deadline):
            raise Unsupported("vượt giới hạn")

    def _ev(self, n: ast.AST, loc: dict, depth: int) -> object:
        self._tick(depth)

        def ev(x: ast.AST) -> object:
            return self._ev(x, loc, depth + 1)

        if isinstance(n, ast.Constant):
            return n.value
        if isinstance(n, ast.Name):
            if n.id in loc:
                return loc[n.id]
            v = self.vars.get(n.id, Unsupported)
            if v is Unsupported:
                raise Unsupported("tên " + n.id)
            if isinstance(v, ast.AST):
                del self.vars[n.id]                     # chặn biến tự tham chiếu
                try:
                    got = self._ev(v, {}, depth + 1)
                except BaseException:
                    self.vars[n.id] = v
                    raise
                self.vars[n.id] = v = got
            return v
        if isinstance(n, (ast.List, ast.Tuple, ast.Set)):
            return [ev(x) for x in n.elts]
        if isinstance(n, ast.Dict):
            return {ev(k): ev(v) for k, v in zip(n.keys, n.values) if k is not None}
        if isinstance(n, ast.Lambda):
            return _Lambda(n, loc)
        if isinstance(n, ast.JoinedStr):
            return "".join(str(ev(v.value)) if isinstance(v, ast.FormattedValue) else str(v.value) for v in n.values)      # type: ignore[attr-defined]
        if isinstance(n, ast.UnaryOp):
            v = ev(n.operand)
            return -v if isinstance(n.op, ast.USub) else ~v if isinstance(n.op, ast.Invert) else (not v)     # type: ignore[operator]
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):      # 'a' + 'b' + ... hàng trăm đoạn: không đệ quy theo độ dài
            parts, left = [n.right], n.left
            while isinstance(left, ast.BinOp) and isinstance(left.op, ast.Add):
                parts.append(left.right)
                left = left.left
            total = ev(left)
            for x in reversed(parts):
                total = self._binop(ast.Add, total, ev(x))
            return total
        if isinstance(n, ast.BinOp):
            return self._binop(type(n.op), ev(n.left), ev(n.right))
        if isinstance(n, ast.Subscript):
            v = ev(n.value)
            if isinstance(n.slice, ast.Slice):
                return v[slice(*[ev(x) if x else None for x in (n.slice.lower, n.slice.upper, n.slice.step)])]      # type: ignore[index]
            return v[ev(n.slice)]                       # type: ignore[index]
        if isinstance(n, ast.IfExp):
            return ev(n.body) if ev(n.test) else ev(n.orelse)
        if isinstance(n, ast.Compare) and len(n.ops) == 1:
            a, b, op = ev(n.left), ev(n.comparators[0]), type(n.ops[0])
            table = {ast.Eq: lambda: a == b, ast.NotEq: lambda: a != b, ast.Lt: lambda: a < b, ast.Gt: lambda: a > b,      # type: ignore[operator]
                     ast.LtE: lambda: a <= b, ast.GtE: lambda: a >= b, ast.In: lambda: a in b, ast.NotIn: lambda: a not in b}     # type: ignore[operator]
            if op in table:
                return table[op]()
        if isinstance(n, (ast.GeneratorExp, ast.ListComp)):
            out: list = []

            def walk(i: int, scope: dict) -> None:
                if i == len(n.generators):
                    out.append(self._ev(n.elt, scope, depth + 1))
                    return
                g = n.generators[i]
                for x in self._ev(g.iter, scope, depth + 1):       # type: ignore[attr-defined]
                    inner = dict(scope)
                    self._bind(g.target, x, inner)
                    if all(self._ev(c, inner, depth + 1) for c in g.ifs):
                        walk(i + 1, inner)
            walk(0, dict(loc))
            return out
        if isinstance(n, ast.Call):
            return self._call(n, loc, depth)
        raise Unsupported(type(n).__name__)

    @staticmethod
    def _binop(op: type, a, b) -> object:               # noqa: ANN001
        if op is ast.Mult:
            size = len(a) if hasattr(a, "__len__") else len(b) if hasattr(b, "__len__") else 0
            times = b if isinstance(b, int) else a
            if size and isinstance(times, int) and size * times > MAX_SIZE:
                raise Unsupported("chuỗi quá lớn")
        if op in (ast.Pow, ast.LShift) and (not isinstance(b, int) or b > 64):
            raise Unsupported("số quá lớn")
        if op is ast.Mod and isinstance(a, (str, bytes)):
            if re.search(r"%[^%]*(?:\d{4,}|\*)", a if isinstance(a, str) else a.decode("latin1")):
                raise Unsupported("độ rộng định dạng lớn")
            return a % (tuple(b) if isinstance(b, list) else b)
        table = {ast.Add: lambda: a + b, ast.Sub: lambda: a - b, ast.Mult: lambda: a * b, ast.Mod: lambda: a % b,
                 ast.BitXor: lambda: a ^ b, ast.BitAnd: lambda: a & b, ast.BitOr: lambda: a | b, ast.FloorDiv: lambda: a // b,
                 ast.RShift: lambda: a >> b, ast.LShift: lambda: a << b, ast.Pow: lambda: a ** b}
        if op not in table:
            raise Unsupported(op.__name__)
        out = table[op]()
        if hasattr(out, "__len__") and len(out) > MAX_SIZE:
            raise Unsupported("chuỗi quá lớn")
        return out

    def _bind(self, target: ast.AST, v: object, loc: dict) -> None:
        if isinstance(target, ast.Name):
            loc[target.id] = v
        elif isinstance(target, (ast.Tuple, ast.List)):
            for t, x in zip(target.elts, v):            # type: ignore[call-overload]
                self._bind(t, x, loc)
        else:
            raise Unsupported("phép gán")

    def _apply(self, f: object, args: list, depth: int) -> object:
        if isinstance(f, _Lambda):
            if isinstance(f.node, ast.FunctionDef):         # hàm lồng: thấy biến của hàm bao ngoài
                return self._user(f.node, args, depth, f.scope)
            loc = {**f.scope, **dict(zip([a.arg for a in f.node.args.args], args))}
            return self._ev(f.node.body, loc, depth + 1)
        if isinstance(f, ast.FunctionDef):
            return self._user(f, args, depth)
        raise Unsupported("gọi giá trị không phải hàm")

    def _call(self, n: ast.Call, loc: dict, depth: int) -> object:
        def ev(x: ast.AST) -> object:
            return self._ev(x, loc, depth + 1)

        fn = n.func
        if isinstance(fn, ast.Lambda):
            return self._apply(_Lambda(fn, loc), [ev(a) for a in n.args], depth)
        if isinstance(fn, ast.Name):
            f = loc.get(fn.id)
            if f is None and isinstance(self.vars.get(fn.id), (_Lambda, ast.Lambda)):
                f = ev(fn)
            f = f if f is not None else self.funcs.get(fn.id)
            if isinstance(f, (_Lambda, ast.FunctionDef)):
                return self._apply(f, [ev(a) for a in n.args], depth)
            if isinstance(self.vars.get(fn.id), (ast.Name, ast.Attribute)):       # d = base64.b64decode; d(x)
                return self._call(ast.Call(func=self.vars[fn.id], args=n.args, keywords=n.keywords), loc, depth + 1)      # type: ignore[arg-type]
        full = self.name(fn)
        short = full.rsplit(".", 1)[-1]
        if full == "map" and len(n.args) == 2:
            return [self._call(ast.Call(func=n.args[0], args=[ast.Constant(x)], keywords=[]), loc, depth + 1) for x in ev(n.args[1])]      # type: ignore[attr-defined]
        if full == "compile" and n.args:
            return ev(n.args[0])
        if n.args:
            decode = {"b64decode": _b64, "urlsafe_b64decode": _b64, "standard_b64decode": _b64, "decodebytes": _b64, "a2b_base64": _b64,
                      "b32decode": base64.b32decode, "b16decode": base64.b16decode, "b85decode": base64.b85decode,
                      "a85decode": base64.a85decode, "z85decode": getattr(base64, "z85decode", None),
                      "unhexlify": binascii.unhexlify, "a2b_hex": binascii.unhexlify, "fromhex": bytes.fromhex}.get(short)
            if decode:
                return decode(ev(n.args[0]))            # type: ignore[arg-type]
            if short == "decompress":
                kind, data = full.split(".")[0], ev(n.args[0])
                for k in [kind] if kind in ("zlib", "gzip", "bz2", "lzma") else ["zlib", "gzip", "bz2", "lzma"]:
                    try:
                        return _inflate(k, data)        # type: ignore[arg-type]
                    except (zlib.error, OSError, EOFError, lzma.LZMAError):
                        continue
                raise Unsupported("giải nén lỗi")
            if full == "codecs.decode" and len(n.args) > 1:
                codec = str(ev(n.args[1]))
                if codec not in _CODECS:
                    raise Unsupported("bảng mã " + codec)
                return codecs.decode(ev(n.args[0]), codec)      # type: ignore[call-overload]
            if full == "marshal.loads":
                return Marshal(ev(n.args[0]))           # type: ignore[arg-type]
            if short == "decrypt" and isinstance(fn, ast.Attribute) and isinstance(fn.value, (ast.Call, ast.Name)):
                return self._fernet(fn.value, ev, ev(n.args[0]))
        if full == "isinstance" and len(n.args) == 2 and isinstance(n.args[1], ast.Name):
            return type(ev(n.args[0])).__name__ == n.args[1].id
        if isinstance(fn, ast.Attribute) and short in ("digest", "hexdigest") and isinstance(fn.value, ast.Call):
            algo = self.name(fn.value.func).removeprefix("hashlib.")
            if algo in ("md5", "sha1", "sha256", "sha512") and fn.value.args:
                return getattr(getattr(hashlib, algo)(ev(fn.value.args[0])), short)()
        if isinstance(fn, ast.Name):
            simple = {"chr": chr, "ord": ord, "int": int, "len": len, "sum": sum, "max": max, "min": min, "list": list, "tuple": tuple,
                      "sorted": sorted, "dict": dict, "hex": hex, "reversed": lambda a: list(reversed(a)),
                      "zip": lambda *a: list(zip(*a)), "enumerate": lambda a: list(enumerate(a)), "bytearray": bytes}
            args = [ev(a) for a in n.args]
            fid = full if full in simple else fn.id
            if fn.id in ("bytes", "bytearray", "range") and args and max((abs(x) for x in args if isinstance(x, int)), default=0) > MAX_SIZE:
                raise Unsupported("chuỗi quá lớn")
            if fn.id == "bytes":
                return bytes(*args)                     # type: ignore[arg-type]
            if fn.id == "range":
                return range(*args)                     # type: ignore[arg-type]
            if fn.id == "str":
                return args[0].decode(str(args[1])) if len(args) > 1 and isinstance(args[0], bytes) else str(args[0])
            if fid in simple:
                return simple[fid](*args)             # type: ignore[operator]
        if isinstance(fn, ast.Attribute):
            if full.endswith("itertools.cycle") and n.args:
                key = ev(n.args[0])
                return key * (200_000 // max(1, len(key)))      # type: ignore[operator,arg-type]
            args = [ev(a) for a in n.args]
            if full == "int.from_bytes":
                return int.from_bytes(*args)            # type: ignore[arg-type]
            v = ev(fn.value)
            if short == "decode" and isinstance(v, bytes) and (not args or str(args[0]).lower() in _CODECS):
                return v.decode(*args)                  # type: ignore[arg-type]
            if short in _METHODS and isinstance(v, (str, bytes, dict, list)):
                out = getattr(v, short)(*args)
                if hasattr(out, "__len__") and len(out) > MAX_SIZE:
                    raise Unsupported("chuỗi quá lớn")
                return out
        raise Unsupported("gọi " + full)

    def _fernet(self, holder: ast.AST, ev, data: object) -> bytes:       # noqa: ANN001
        if isinstance(holder, ast.Name):
            holder = self.vars.get(holder.id)           # type: ignore[assignment]
        if not (isinstance(holder, ast.Call) and holder.args and self.name(holder.func).endswith("Fernet")):
            raise Unsupported("decrypt")
        try:
            from cryptography.fernet import Fernet
        except ImportError:
            raise Unsupported("chưa cài cryptography") from None
        return Fernet(ev(holder.args[0])).decrypt(data)         # type: ignore[arg-type]

    def _user(self, f: ast.FunctionDef, args: list, depth: int, scope: dict | None = None) -> object:
        """Hàm giải mã nhỏ do mẫu tự viết: chỉ gán, lặp, rẽ nhánh, return và append."""
        loc: dict = dict(zip([a.arg for a in f.args.args], args))
        for a, d in zip(reversed(f.args.args), reversed(f.args.defaults)):
            if a.arg not in loc:
                loc[a.arg] = self._ev(d, {}, depth + 1)
        loc = {**(scope or {}), **loc}
        steps = self._body(f.body, loc, depth + 1)
        if _has_yield(f):
            return steps                                # hàm sinh: nơi gọi lấy tới đâu tính tới đó
        try:
            for _ in steps:
                pass
        except _Return as r:
            return r.value
        return None

    def _body(self, body: list[ast.stmt], loc: dict, depth: int) -> Iterator[object]:
        def ev(x: ast.AST) -> object:
            return self._ev(x, loc, depth + 1)

        for st in body:
            self._tick(depth)
            if isinstance(st, ast.Return):
                raise _Return(ev(st.value) if st.value else None)
            if isinstance(st, ast.Assign):
                v = ev(st.value)
                for t in st.targets:
                    if isinstance(t, ast.Subscript):
                        ev(t.value)[ev(t.slice)] = v    # type: ignore[index]
                    else:
                        self._bind(t, v, loc)
            elif isinstance(st, ast.FunctionDef):
                loc[st.name] = _Lambda(st, loc)
            elif isinstance(st, ast.AugAssign) and isinstance(st.target, ast.Name):
                loc[st.target.id] = self._binop(type(st.op), ev(st.target), ev(st.value))
            elif isinstance(st, ast.For):
                for x in ev(st.iter):                   # type: ignore[attr-defined]
                    self._bind(st.target, x, loc)
                    yield from self._body(st.body, loc, depth + 1)
            elif isinstance(st, ast.While):
                while ev(st.test):
                    yield from self._body(st.body, loc, depth + 1)
            elif isinstance(st, ast.If):
                yield from self._body(st.body if ev(st.test) else st.orelse, loc, depth + 1)
            elif isinstance(st, ast.Try):
                yield from self._body(st.body, loc, depth + 1)
            elif isinstance(st, ast.Expr) and isinstance(st.value, ast.Yield):
                yield ev(st.value.value) if st.value.value else None
            elif isinstance(st, ast.Expr) and isinstance(st.value, ast.Constant) or isinstance(st, (ast.Pass, ast.Import, ast.ImportFrom)):
                continue
            elif isinstance(st, ast.Expr) and isinstance(st.value, ast.Call) and isinstance(st.value.func, ast.Attribute) \
                    and st.value.func.attr in ("append", "extend") and st.value.args:
                target = ev(st.value.func.value)
                if not isinstance(target, list) or len(target) > MAX_SIZE:
                    raise Unsupported("append")
                getattr(target, st.value.func.attr)(ev(st.value.args[0]))
            else:
                raise Unsupported(type(st).__name__)


class _Fold(ast.NodeTransformer):
    """Thay biểu thức ghép/giải chuỗi bằng chính chuỗi kết quả, để tìm được tên hàm và địa chỉ bị giấu."""

    def __init__(self, ev: Evaluator) -> None:
        self.ev, self.lines = ev, []        # type: ignore[var-annotated]

    def _try(self, n: ast.AST) -> ast.AST:
        if time.monotonic() > self.ev.deadline:
            return n
        try:
            v = self.ev.value(n)
        except Unsupported:
            return self.generic_visit(n)
        if isinstance(v, bytes) and not isinstance(v, Marshal):
            try:
                v = v.decode("utf-8")
            except UnicodeDecodeError:
                return n
        if isinstance(v, str) and 1 < len(v) <= 200_000 and (v.isprintable() or "\n" in v):
            self.lines.append((getattr(n, "lineno", 0), v))
            return ast.copy_location(ast.Constant(v), n)
        return n

    def visit_BinOp(self, n: ast.BinOp) -> ast.AST:
        return self._try(n) if isinstance(n.op, (ast.Add, ast.Mod)) else self.generic_visit(n)

    def visit_Call(self, n: ast.Call) -> ast.AST:
        short = self.ev.name(n.func).rsplit(".", 1)[-1]
        if short in _FOLD or isinstance(n.func, ast.Name) and n.func.id in self.ev.funcs and n.args:
            return self._try(n)
        return self.generic_visit(n)

    def visit_JoinedStr(self, n: ast.JoinedStr) -> ast.AST:
        out = ""
        for v in n.values:                  # phần không tính được thành {...} để nơi tìm IOC biết là chỗ điền biến
            if isinstance(v, ast.FormattedValue):
                got = self._try(v.value)
                out += got.value if isinstance(got, ast.Constant) and isinstance(got.value, str) else "{...}"
            else:
                out += str(v.value)         # type: ignore[attr-defined]
        return ast.copy_location(ast.Constant(out), n)


_FOLD = {"b64decode", "urlsafe_b64decode", "b32decode", "b85decode", "fromhex", "unhexlify", "decompress", "decrypt", "join", "decode",
         "replace"}


def fold(tree: ast.Module, parent: Evaluator | None, deadline: float) -> tuple[list[tuple[int, str]], list[tuple[int, str]]]:
    """([(dòng, chuỗi đã gỡ)], [(dòng, câu lệnh viết lại)]). Câu lệnh có chuỗi giấu được viết lại với giá trị thật và tên thật
    của module (`__import__('os').system` -> `os.system`). Sửa trên chính `tree`, gọi sau khi đã dùng xong cây."""
    f = _Fold(Evaluator(tree, parent, deadline))
    try:
        new = f.visit(tree)
    except RecursionError:
        return f.lines, []
    marks = {ln for ln, _ in f.lines}
    out = []
    for st in ast.walk(new):
        if isinstance(st, ast.stmt) and not hasattr(st, "body") and {x.lineno for x in ast.walk(st) if hasattr(x, "lineno")} & marks:
            text = re.sub(r"__import__\('([\w.]+)'\)", r"\1", ast.unparse(st))
            out.append((st.lineno, text))
    return f.lines, out
