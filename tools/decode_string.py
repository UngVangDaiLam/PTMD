"""Tool `decode_string`: giải base64 / base32 / base85 / hex / zlib / gzip / bz2 / lzma / rot13 /
đảo ngược chuỗi, có thể nối nhiều lớp (vd. "base64,zlib") hoặc "auto" tự dò tối đa 5 lớp.

TUYỆT ĐỐI không thực thi kết quả: chỉ trả bản xem trước dạng text + IOC tìm thấy.
Không có bước nào gọi exec/eval/marshal.loads/pickle.
"""

from __future__ import annotations

import ast
import base64
import binascii
import bz2
import codecs
import gzip
import io
import lzma
import re
import time
import warnings
import zlib
from pathlib import Path

from tools.common import extract_iocs, is_binary

NAME = "decode_string"
DESCRIPTION = (
    "Giải mã một chuỗi bị làm rối (base64, base32, base85, hex, zlib, gzip, bz2, lzma, rot13, reverse). "
    "methods: danh sách theo thứ tự, vd. [\"base64\",\"zlib\"], hoặc \"auto\" để tự dò. "
    "Kết quả chỉ để đọc, KHÔNG bao giờ chạy."
)
INPUT_SCHEMA = {"data": "chuỗi cần giải (bỏ dấu nháy)", "methods": "\"auto\" hoặc danh sách cách giải"}

MAX_INPUT = 200_000
MAX_OUTPUT = 5 * 1024 * 1024  # chặn decompression bomb
PREVIEW = 1500
AUTO_MAX_LAYERS = 5
# Đọc chuỗi mã hoá thẳng từ file của gói: mô hình chỉ thấy đoạn đã cắt ngắn ("=s1oj…") nên không tự chép đủ được.
MIN_LITERAL = 40
MAX_LITERAL = 5 * 1024 * 1024
MAX_SOURCE = 5 * 1024 * 1024
MAX_FILES = 300
PEEL_MAX_LAYERS = 120           # bộ làm rối phổ biến bọc exec(b64+zlib) hàng chục lớp
PEEL_MAX_SECONDS = 10.0
_CUT = re.compile(r"(?:…|\.\.\.)\s*$")
_WRAPPER = re.compile(r"\b(?:exec|eval|b64decode|decompress|compile)\b|\(_\)\(")

_B64 = re.compile(rb"^[A-Za-z0-9+/=\s_-]+$")
_HEX = re.compile(rb"^(?:0x)?[0-9a-fA-F\s]+$")


def _bounded_decompress(data: bytes, kind: str) -> bytes:
    if kind == "zlib":
        d = zlib.decompressobj(wbits=47)  # tự nhận zlib/gzip header
        out = d.decompress(data, MAX_OUTPUT + 1)
    elif kind == "gzip":
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as g:
            out = g.read(MAX_OUTPUT + 1)
    elif kind == "bz2":
        d = bz2.BZ2Decompressor()
        out = d.decompress(data, MAX_OUTPUT + 1)
    elif kind == "lzma":
        d = lzma.LZMADecompressor()
        out = d.decompress(data, MAX_OUTPUT + 1)
    else:
        raise ValueError(kind)
    if len(out) > MAX_OUTPUT:
        raise ValueError("kết quả giải nén vượt 5 MB (nghi decompression bomb)")
    return out


def _decode(data: bytes, method: str) -> bytes:
    m = method.lower().strip()
    if m == "base64":
        s = re.sub(rb"\s+", b"", data)
        s = s.replace(b"-", b"+").replace(b"_", b"/")
        return base64.b64decode(s + b"=" * (-len(s) % 4), validate=True)
    if m == "base32":
        s = re.sub(rb"\s+", b"", data).upper()
        return base64.b32decode(s + b"=" * (-len(s) % 8))
    if m == "base85":
        return base64.b85decode(re.sub(rb"\s+", b"", data))
    if m == "a85":
        return base64.a85decode(re.sub(rb"\s+", b"", data))
    if m == "hex":
        s = re.sub(rb"\s+|0x|\\x", b"", data)
        return binascii.unhexlify(s)
    if m in {"zlib", "gzip", "bz2", "lzma"}:
        return _bounded_decompress(data, m)
    if m == "rot13":
        return codecs.encode(data.decode("latin-1"), "rot13").encode("latin-1")
    if m == "reverse":
        return data[::-1]
    raise ValueError(f"cách giải không hỗ trợ: {method}")


def _auto_next(data: bytes) -> list[str]:
    """Các cách thử theo thứ tự, dựa trên hình dạng dữ liệu."""
    if data[:2] in (b"\x78\x9c", b"\x78\x01", b"\x78\xda", b"\x78\x5e"):
        return ["zlib"]
    if data[:2] == b"\x1f\x8b":
        return ["gzip"]
    if data[:3] == b"BZh":
        return ["bz2"]
    if data[:6] == b"\xfd7zXZ\x00":
        return ["lzma"]
    s = data.strip()
    if len(s) >= 8 and _HEX.match(s) and len(re.sub(rb"\s+|0x", b"", s)) % 2 == 0:
        return ["hex", "base64"]
    if s.startswith(b"=") and _B64.match(s):  # base64 bị đảo ngược
        return ["reverse"]
    if len(s) >= 8 and _B64.match(s):
        # Base64 đảo ngược không có dấu "=" ở đầu trông y hệt base64 thường (pypiion): chỉ đảo khi đảo xong giải được.
        return ["reverse"] if _reversed_base64(s) else ["base64"]
    return []


def _reversed_base64(s: bytes) -> bool:
    """Đảo ngược thì ra dữ liệu nén hoặc chữ đọc được, còn để nguyên thì không."""
    def quality(b: bytes) -> int:
        try:
            out = _decode(b, "base64")
        except Exception:
            return 0
        if len(out) < 8:
            return 0
        if out[:2] in (b"\x78\x9c", b"\x78\x01", b"\x78\xda", b"\x78\x5e", b"\x1f\x8b") or out[:3] == b"BZh":
            return 2
        try:
            return 2 if out.decode("utf-8").isprintable() or not is_binary(out) else 0
        except UnicodeDecodeError:
            return 0
    return quality(s[::-1]) > quality(s)


def _preview(b: bytes) -> dict:
    if is_binary(b):
        return {"kind": "binary", "size": len(b), "head_hex": b[:48].hex()}
    text = b.decode("utf-8", errors="replace")
    return {"kind": "text", "size": len(b), "text": text[:PREVIEW] + ("…" if len(text) > PREVIEW else "")}


def auto_decode(cur: bytes) -> tuple[bytes, list[str], list[str]]:
    """Tự dò tối đa AUTO_MAX_LAYERS lớp. Trả (kết quả, cách đã dùng, lỗi)."""
    applied: list[str] = []
    errors: list[str] = []
    for _ in range(AUTO_MAX_LAYERS):
        for m in _auto_next(cur):
            try:
                nxt = _decode(cur, m)
            except Exception as e:  # thử cách khác
                errors.append(f"{m}: {type(e).__name__}")
                continue
            if not nxt or nxt == cur:
                continue
            # base64/hex "giải được" nhưng ra rác nhị phân không nén -> không phải lớp mã hoá thật
            if m in {"base64", "hex"} and is_binary(nxt) and not _auto_next(nxt):
                errors.append(f"{m}: ra dữ liệu rác")
                continue
            cur = nxt
            applied.append(m)
            break
        else:
            break
    return cur, applied, errors


def literals(source: str) -> list[tuple[int, int, bytes]]:
    """Hằng chuỗi/bytes dài trong mã Python: [(dòng đầu, dòng cuối, dữ liệu)]. Chỉ phân tích cú pháp, không chạy."""
    if len(source) > MAX_SOURCE:
        return []
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")         # "\\p" trong chuỗi của mẫu chỉ gây cảnh báo
            tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []
    out = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Constant) and isinstance(n.value, (str, bytes)) and MIN_LITERAL <= len(n.value) <= MAX_LITERAL:
            v = n.value if isinstance(n.value, bytes) else n.value.encode("utf-8", errors="replace")
            out.append((n.lineno, n.end_lineno or n.lineno, v))
    return out


def peel(data: bytes) -> tuple[bytes, list[str], int]:
    """Giải `data`; nếu kết quả lại là một lệnh bọc quanh một chuỗi mã hoá khác (exec((_)(b'...'))) thì giải tiếp.
    Trả (kết quả, cách giải của lớp đầu, số lớp). Không chạy gì."""
    t0 = time.perf_counter()
    first: list[str] = []
    layers = 0
    while layers < PEEL_MAX_LAYERS and time.perf_counter() - t0 < PEEL_MAX_SECONDS:
        out, applied, _ = auto_decode(data)
        if not applied:
            break
        first = first or applied
        layers += 1
        data = out
        if is_binary(out):
            break
        text = out.decode("utf-8", errors="replace")
        inner = max(literals(text), key=lambda x: len(x[2]), default=None)
        if inner is None or len(inner[2]) < 0.6 * len(text) or not _WRAPPER.search(text[:400]):
            break
        nxt, ok, _ = auto_decode(inner[2])
        if not ok or nxt == inner[2]:
            break
        data = inner[2]
    return data, first, layers


def _describe(cur: bytes, applied: list[str], layers: int = 1) -> dict:
    out: dict = {"applied": applied, "result": _preview(cur)}
    if layers > 1:
        out["layers"] = layers
    if out["result"]["kind"] == "text":
        full = cur.decode("utf-8", errors="replace")
        out["iocs"] = extract_iocs(full, max_items=15)
        low = full[:200_000].lower()
        out["looks_like_code"] = any(k in low for k in ("import ", "exec(", "eval(", "def ", "subprocess", "os.system"))
    return out


def decode_near(source: str, a: int, b: int, limit: int = 2) -> list[dict]:
    """Giải các chuỗi mã hoá nằm trong dòng [a, b] của mã Python. Chỉ giữ kết quả là mã hoặc có IOC."""
    got = []
    for start, end, data in sorted(literals(source), key=lambda x: -len(x[2])):
        if end < a or start > b or len(got) >= limit:
            continue
        cur, applied, layers = peel(data)
        if not applied or applied == ["reverse"]:
            continue
        out = _describe(cur, applied, layers)
        if out.get("looks_like_code") or out.get("iocs"):
            got.append({**out, "line": start})
    return got


def _from_files(root: Path, data: str) -> tuple[str, int, bytes] | None:
    """Chuỗi đầy đủ trong gói bắt đầu giống phần mô hình đưa. Nhiều chuỗi khác nhau cùng khớp thì không đoán."""
    head = _CUT.sub("", data).strip().strip("'\"").encode("utf-8", errors="replace")
    head = head[:40]
    if len(head) < 5:
        return None
    hits: dict[bytes, tuple[str, int]] = {}
    files = [p for p in sorted(root.rglob("*")) if p.suffix.lower() in {".py", ".pyw", ".pth"} and p.is_file()
             and not p.is_symlink()][:MAX_FILES]
    for p in files:
        try:
            if p.stat().st_size > MAX_SOURCE:
                continue
            src = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if head.decode("utf-8", errors="replace") not in src:
            continue
        for line, _, v in literals(src):
            if v.startswith(head):
                hits.setdefault(v, (p.relative_to(root).as_posix(), line))
    if len(hits) != 1:
        return None
    v, (file, line) = next(iter(hits.items()))
    return file, line, v


def run(input: dict) -> dict:
    out = _run(input)
    data, root = input.get("data"), input.get("_root")
    if not root or not isinstance(data, str) or not data:
        return out
    if out.get("applied") and not out.get("error") and not _CUT.search(data) and out.get("result", {}).get("kind") == "text":
        return out
    hit = _from_files(Path(str(root)), data)            # chuỗi bị cắt ngắn hoặc giải lỗi: lấy bản đầy đủ trong gói
    if hit is None:
        return out
    cur, applied, layers = peel(hit[2])
    if not applied:
        return out
    return {**_describe(cur, applied, layers), "source": f"{hit[0]}:{hit[1]}",
            "note": "đã lấy chuỗi đầy đủ từ file của gói vì chuỗi đưa vào bị cắt ngắn hoặc không giải được"}


def _run(input: dict) -> dict:
    data = input.get("data")
    if not isinstance(data, str) or not data:
        return {"error": "thiếu 'data' (chuỗi cần giải)"}
    if len(data) > MAX_INPUT:
        return {"error": f"chuỗi quá dài ({len(data)} ký tự, tối đa {MAX_INPUT})"}
    cur = data.strip().strip("'\"").encode("utf-8", errors="replace")
    if cur[:2] in (b"b'", b'b"'):
        cur = cur[2:].rstrip(b"'\"")
    methods = input.get("methods", "auto")

    applied: list[str] = []
    errors: list[str] = []
    if methods == "auto" or methods == ["auto"]:
        cur, applied, errors = auto_decode(cur)
    else:
        if isinstance(methods, str):
            methods = [x for x in re.split(r"[,\s+>|]+", methods) if x]
        if not isinstance(methods, list) or len(methods) > 10:
            return {"error": "methods phải là 'auto' hoặc danh sách ≤ 10 cách giải"}
        for m in methods:
            try:
                cur = _decode(cur, str(m))
                applied.append(str(m))
            except Exception as e:
                return {"error": f"giải '{m}' thất bại sau {applied}: {type(e).__name__}: {e}",
                        "partial": _preview(cur)}

    out = _describe(cur, applied)
    if not applied:
        out["note"] = "không nhận ra lớp mã hoá nào" + (f" (thử: {errors[:5]})" if errors else "")
    return out
