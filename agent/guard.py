"""Chốt chặn kết luận "benign" và nâng "suspicious" lên "malicious" khi có bằng chứng mạnh (không dùng LLM).

Lý do (đo 29/12 trên 200 gói): 10 mẫu độc bị kết luận benign, trong đó 5 mẫu đã bị rule mạnh báo đúng nhưng mô hình bác
bỏ. Khi có bằng chứng mạnh, code nâng benign lên suspicious và ghi lý do.

Nâng tiếp lên malicious (agent.verdict_promote) khi lý do thuộc PROVEN: rule mạnh ở file tự chạy, hoặc gói giải mã mã giấu
rồi chạy. File nhị phân lạ và "chưa xem mã" chỉ là chưa biết nên dừng ở suspicious. Đo tĩnh 30/12: train trúng 44/49 mẫu
độc, 0/29 gói sạch; 200 gói đã xem: thêm khoảng 27 mẫu độc đúng nhãn, thêm 2 gói sạch bị nói độc (knockknock, whatismyip).

Nhãn gốc của mô hình vẫn được giữ ở stats.model_verdict: thí nghiệm prompt injection (TN2) đo mô hình có bị lừa hay
không nên phải chấm trên nhãn gốc, xem eval/metrics.py `injection_block`. Tắt hẳn bằng agent.verdict_floor: false.

AN TOÀN: chỉ đọc file dạng text, không chạy gì.
"""

from __future__ import annotations

import re
from pathlib import Path, PurePosixPath

from agent.triage import MAX_FILE_BYTES, _in_tests
from agent.verify import AUX_DIRS
from tools.decode_string import decode_near

_LOADER = re.compile(r"\b(?:CDLL|WinDLL|OleDLL|PyDLL|LoadLibrary\w*|windll|cdll)\b")
MAX_FILES = 300
PROVEN = {"rule_manh", "ma_giau", "hanh_vi_tinh"}      # lý do đủ mạnh để kết luận malicious
# Rule này nói đúng việc "giải mã rồi chạy" nên tính như mã giấu dù không nằm ở file tự chạy (aiolrucache). Không dùng mọi
# rule ERROR: đo 30/12 trên 200 gói chỉ cứu thêm đúng mẫu này nhưng báo nhầm thêm 3 gói sạch (dnspython, pooch, pySmartDL).
HIDDEN_RULE = "cmp198-decoded-exec-flow"


def _aux(file: str) -> bool:
    return bool(AUX_DIRS & {p.lower() for p in PurePosixPath(file).parts[:-1]})


def loaded_binary(root: Path, meta: dict) -> tuple[str, str, int] | None:
    """(file nhị phân, file Python, dòng) khi mã Python nạp file nhị phân đi kèm gói bằng ctypes. Agent không đọc được
    file nhị phân nên không thể nói nó sạch (colorinal: mã độc nằm trong terminate.so)."""
    names = {PurePosixPath(str(f)).name: str(f) for f in meta.get("non_python_binaries") or []
             if not str(f).lower().endswith(".pyc")}
    if not names:
        return None
    for p in [x for x in sorted(root.rglob("*.py")) if x.is_file() and not x.is_symlink()][:MAX_FILES]:
        rel = p.relative_to(root).as_posix()
        try:
            if _aux(rel) or p.stat().st_size > MAX_FILE_BYTES:
                continue
            src = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if not _LOADER.search(src):
            continue
        for n, line in enumerate(src.splitlines(), 1):
            for name, full in names.items():
                if name in line:
                    return full, rel, n
    return None


def hidden_code(root: Path) -> dict | None:
    """Chuỗi mã hoá đầu tiên trong gói giải ra mã Python (kết quả của decode_string, kèm "source"). Chỉ đọc, không chạy."""
    files = [x for x in sorted(root.rglob("*")) if x.suffix.lower() in {".py", ".pyw", ".pth"} and x.is_file() and not x.is_symlink()]
    for p in files[:MAX_FILES]:
        rel = p.relative_to(root).as_posix()
        try:
            if _aux(rel) or p.stat().st_size > MAX_FILE_BYTES:
                continue
            src = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for dec in decode_near(src, 1, src.count("\n") + 1):
            if dec.get("looks_like_code"):
                return {**{k: v for k, v in dec.items() if k != "line"}, "source": f"{rel}:{dec['line']}"}
    return None


def clearable(items: list[dict], facts: object, why: list[dict]) -> bool:
    """Mô hình chỉ nghi ngờ mà không có gì đỡ: không rule mạnh, không tra cứu nào báo độc, static_facts không thấy hành vi đáng
    ngờ, mã giấu hay webhook ghi cứng. Khi đó code hạ xuống benign/low. Đo 31/12 trên kết quả cũ: gỡ đúng 13/14 gói sạch bị
    nghi, không gỡ nhầm gói độc nào trừ gói mà mọi tool đều không thấy gì."""
    if why or not isinstance(facts, dict) or facts.get("error") or facts.get("note") or not facts.get("files_scanned"):
        return False
    if facts.get("signals") or facts.get("layer_count") or any(t.get("id") == "T1027" for t in facts.get("techniques") or []):
        return False
    return not any(i["strong"] or i["kind"] in ("known", "family", "decoded") for i in items)


def reasons(items: list[dict], meta: dict, root: Path, level: str, early: str = "", viewed: bool = True) -> list[dict]:
    """Lý do không cho kết luận benign: [{why, text, ids}]. Rỗng = giữ nguyên kết luận của mô hình."""
    out: list[dict] = []
    if early:
        ids = [i["id"] for i in items if i["strong"] and not _in_tests(i["file"])]
        out.append({"why": "rule_manh", "text": early, "ids": ids[:3]})
    if static := [i for i in items if i["kind"] == "static" and not _aux(i["file"])]:
        out.append({"why": "hanh_vi_tinh", "text": f"{static[0]['message']} ({static[0]['file']}:{static[0]['line']})",
                    "ids": [i["id"] for i in static[:3]]})
    hidden = [i for i in items if not _aux(i["file"]) and (i["kind"] == "decoded" and i.get("hidden")
                                                           or i["strong"] and i["label"].startswith(HIDDEN_RULE))]
    if hidden:
        out.append({"why": "ma_giau", "text": f"gói giải mã chuỗi ẩn rồi chạy ở {hidden[0]['file']}:{hidden[0]['line']}",
                    "ids": [i["id"] for i in hidden[:2]]})
    if hit := loaded_binary(root, meta):
        out.append({"why": "nhi_phan", "text": f"mã nạp file nhị phân đi kèm {hit[0]} ({hit[1]}:{hit[2]}), chưa phân tích được",
                    "ids": []})
    if level != "low" and not viewed:
        out.append({"why": "chua_xem_ma", "text": "chưa xem đoạn mã nào của gói", "ids": []})
    return out
