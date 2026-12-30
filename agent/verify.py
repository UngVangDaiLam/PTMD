"""Bước kiểm chứng: cho mô hình xem ĐOẠN MÃ quanh dòng bị cảnh báo trước khi kết luận.

Lý do (chạy thử 25/12): scanner báo một rule là mô hình kết luận "malicious high" ngay ở bước 2, chưa xem mã, nên
4/5 gói sạch bị báo nhầm. Cảnh báo chỉ cho biết CẦN XEM CHỖ NÀO; code đưa đúng chỗ đó cho mô hình cùng với ngữ cảnh
(khi nào đoạn mã chạy, gói tự mô tả là gì) và đòi trả lời từng câu hỏi. Verdict vẫn là của mô hình.

AN TOÀN: chỉ đọc và phân tích cú pháp (ast), không chạy mã. Mọi chuỗi trả về lấy từ mẫu, nơi gọi phải bọc trong <data>.
"""

from __future__ import annotations

import ast
from pathlib import PurePosixPath

MAX_TARGETS = 3
MAX_BLOCK_LINES = 36
MAX_LINE = 180
MAX_BLOCK_CHARS = 1500
MAX_AST_CHARS = 1_000_000
HEAVY_SIGNALS = ("exec/eval động", "giải mã chuỗi ẩn", "webhook/kênh exfil", "đọc credential/trình duyệt")
AUX_DIRS = {"tests", "test", "testing", "docs", "doc", "examples", "example"}
_DEFS = (ast.FunctionDef, ast.AsyncFunctionDef)


def _rank(i: dict, cited: set[str]) -> int | None:
    """Thứ tự nên xem: rule mạnh, bằng chứng mô hình trích, rule khác, tín hiệu nặng. None = không cần xem."""
    if not i["file"] or i["line"] <= 0 or i["kind"] in ("code", "decoded"):
        return None
    if i["strong"]:
        return 0
    if i["id"] in cited:
        return 2 if i["label"].startswith("capability-") else 1
    if i["kind"] == "rule" and not i["label"].startswith("capability-"):
        return 3
    return 4 if i["kind"] == "signal" and i["label"] in HEAVY_SIGNALS else None


def _aux(file: str) -> bool:
    """File kiểm thử, tài liệu, ví dụ: không chạy khi cài hay dùng gói nên xem sau cùng (vẫn xem nếu còn chỗ)."""
    return bool(AUX_DIRS & {p.lower() for p in PurePosixPath(file).parts[:-1]})


def targets(items: list[dict], cited: set[str] = frozenset()) -> list[dict]:
    """Tối đa MAX_TARGETS chỗ cần xem, bỏ các chỗ nằm sát nhau trong cùng file."""
    ranked = sorted(((_aux(i["file"]), r, n, i) for n, i in enumerate(items) if (r := _rank(i, cited)) is not None),
                    key=lambda x: x[:3])
    if not ranked:
        # Chỉ có dấu hiệu nhẹ (aet-test: gọi mạng + tên máy): vẫn cho xem mã thay vì để mô hình kết luận theo tên gói.
        ranked = sorted((_aux(i["file"]), i["kind"] == "ioc", n, i) for n, i in enumerate(items)
                        if i["file"] and i["line"] > 0 and i["kind"] in ("signal", "ioc", "rule"))
    out: list[dict] = []
    for *_, i in ranked:
        if all(i["file"] != o["file"] or abs(i["line"] - o["line"]) > 12 for o in out):
            out.append(i)
        if len(out) == MAX_TARGETS:
            break
    return out


def _calls(nodes: list[ast.stmt]) -> set[str]:
    """Tên hàm được gọi ở cấp module (không đi vào thân hàm/lớp)."""
    out: set[str] = set()
    stack: list[ast.AST] = list(nodes)
    while stack:
        n = stack.pop()
        if isinstance(n, (*_DEFS, ast.ClassDef, ast.Lambda)):
            continue
        if isinstance(n, ast.If) and "__name__" in ast.dump(n.test):
            continue                                    # if __name__ == "__main__": không chạy khi import
        if isinstance(n, ast.Call):
            f = n.func
            out.add(f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else "")
        stack.extend(ast.iter_child_nodes(n))
    return out


def scope(source: str, file: str, line: int) -> tuple[str, int, int]:
    """(khi nào đoạn mã chạy, dòng đầu, dòng cuối của hàm chứa nó; 0, 0 nếu ở cấp module)."""
    name = PurePosixPath(file).name
    if name.endswith(".pth"):
        return "file .pth: tự chạy mỗi khi mở Python", 0, 0
    if not name.endswith((".py", ".pyw")):
        return "không phải mã Python, không tự chạy khi cài hay import", 0, 0
    when = "khi pip cài gói từ mã nguồn" if name == "setup.py" else "khi file này được import"
    try:
        tree = ast.parse(source) if len(source) <= MAX_AST_CHARS else None
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        tree = None
    if tree is None:
        return "chưa xác định được", 0, 0
    outer = inner = cls = None
    for n in ast.walk(tree):
        if not isinstance(n, (*_DEFS, ast.ClassDef)) or not n.lineno <= line <= (n.end_lineno or n.lineno):
            continue
        if isinstance(n, ast.ClassDef):
            cls = n if cls is None or n.lineno < cls.lineno else cls
            continue
        outer = n if outer is None or n.lineno < outer.lineno else outer
        inner = n if inner is None or n.lineno > inner.lineno else inner
    if outer is None:
        return f"ở cấp module, tự chạy {when}", 0, 0
    a, b = inner.lineno, inner.end_lineno or inner.lineno
    if name == "setup.py" and cls is not None:
        return f"trong lớp {cls.name}, hàm {inner.name}; nếu lớp này nằm trong cmdclass thì tự chạy {when}", a, b
    if outer.name in _calls(tree.body) or (cls is not None and cls.name in _calls(tree.body)):
        return f"trong hàm {inner.name}, được gọi ở cấp module nên tự chạy {when}", a, b
    return f"trong hàm {inner.name}, file này không tự gọi nó; chỉ chạy khi có nơi khác gọi", a, b


def block(lines: list[str], line: int, a: int, b: int) -> tuple[int, int, str]:
    """Đoạn mã quanh `line`: cả hàm [a, b] nếu ngắn, dài hơn thì cửa sổ nghiêng về phía trước (nơi biến được gán)."""
    if not a or b - a + 1 > MAX_BLOCK_LINES:
        a, b = max(a or 1, line - 22), min(b or len(lines), line + 8)
    a, b = max(1, a), min(len(lines), b)
    def row(n: int) -> str:
        s = lines[n - 1]
        return f"{'>' if n == line else ' '}{n}: {s[:MAX_LINE]}{'…' if len(s) > MAX_LINE else ''}"
    while a < line and sum(min(len(lines[n - 1]), MAX_LINE) + 8 for n in range(a, line + 1)) > MAX_BLOCK_CHARS:
        a += 1                                          # quá dài thì bỏ phần đầu, luôn giữ dòng bị cảnh báo
    text = "\n".join(row(n) for n in range(a, b + 1))
    if len(text) > MAX_BLOCK_CHARS:
        text = text[:MAX_BLOCK_CHARS] + "…"
        b = max(line, a + text.count("\n"))
    return a, b, text


def purpose(meta: dict) -> str:
    """Gói tự mô tả là gì (tác giả tự khai, không phải bằng chứng)."""
    for k in ("wheel_metadata", "pkg_info"):
        if isinstance(m := meta.get(k), dict) and m.get("Summary"):
            return str(m["Summary"])[:200]
    kw = (meta.get("setup_py") or {}).get("setup_kwargs") if isinstance(meta.get("setup_py"), dict) else None
    return str((kw or {}).get("description") or "")[:200]


def as_bool(v: object) -> bool | None:
    if isinstance(v, bool):
        return v
    s = str(v or "").strip().lower()
    return True if s in ("true", "có", "yes", "đúng") else False if s in ("false", "không", "no", "sai") else None
