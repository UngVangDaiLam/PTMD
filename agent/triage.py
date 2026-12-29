"""Phân loại sơ bộ (triage) gói sau read_metadata, trước khi cho mô hình gọi tool.

Mục đích (góp ý giữa kỳ): agent không chạy lần lượt mọi tool mà QUYẾT ĐỊNH dựa trên tín hiệu ban đầu.
Triage là bước tĩnh, rẻ, không dùng LLM: đọc kết quả read_metadata và quét nhanh bằng regex các file mã
để tìm lời gọi nhạy cảm (tương tự vai trò của DIE/import table với file PE, nhưng cho mã nguồn Python).
Kết quả gồm mức nghi ngờ, các tín hiệu kèm file:dòng, file cần xem và danh sách tool được phép gọi.

AN TOÀN: chỉ đọc text, không import/chạy mã của gói.
"""

from __future__ import annotations

import re
from pathlib import Path

from tools.common import code_lines

CODE_SUFFIXES = {".py", ".pyw", ".pth", ".sh", ".ps1", ".bat", ".cmd", ".js", ".vbs"}
MAX_FILE_BYTES = 5_000_000       # bằng giới hạn của Semgrep; file mã lớn hơn thì không quét
# File mã lớn chỉ là dấu hiệu YẾU: có thể là payload nhúng (WhiteSnake) hoặc dữ liệu, mã sinh tự động hợp lệ. Dùng để
# biết chỗ cần xem, không phải bằng chứng gói độc (agent/evidence.py không nhận nó làm bằng chứng duy nhất).
BIG_FILE_BYTES = 512 * 1024
BIG_FILE_SIGNAL = "file mã lớn bất thường"
MAX_FILES_SCANNED = 300
MAX_HITS = 12

# (nhãn, regex, trọng số). Trọng số cao = gần như chỉ gặp trong mã độc khi đi cùng nhau.
# Danh sách này KHÔNG phủ hết mọi cách viết; gói lọt xuống mức low vẫn được code quét Semgrep (react_loop).
PATTERNS: list[tuple[str, re.Pattern[str], int]] = [
    # Bỏ `model.eval()`, `cursor.exec()`, `def eval(`: phương thức trùng tên, không phải hàm dựng sẵn.
    ("exec/eval động", re.compile(
        r"(?<![\w.])(?<!def )(exec|eval)\s*\(|(?:builtins|__builtins__|window)\.(exec|eval)\s*\("
        r"|__import__\s*\(\s*['\"](os|subprocess|socket)"
        r"|getattr\s*\(\s*(os|subprocess|builtins|__builtins__)\s*,(?!\s*['\"]\w+['\"]\s*[,)])"
        r"|getattr\s*\([^,()]+,\s*['\"](system|popen|Popen|exec|eval)['\"]"), 3),
    ("giải mã chuỗi ẩn", re.compile(r"b64decode|b85decode|b32decode|marshal\.loads|zlib\.decompress|codecs\.decode\([^)]*rot"), 2),
    ("giải mã hex hoặc nạp pickle", re.compile(r"bytes\.fromhex|unhexlify|(?<![\w.])c?[pP]ickle\.loads?\s*\("), 1),
    ("chạy lệnh hệ thống", re.compile(
        r"subprocess\.(Popen|run|call|check_output|check_call|getoutput|getstatusoutput)|os\.(system|popen|exec[lv]p?e?)\b"
        r"|\bpty\.spawn|create_subprocess_(?:exec|shell)"
        r"|from\s+subprocess\s+import|import\s+subprocess\s+as\b|from\s+os\s+import\s.*\b(?:system|popen)\b"), 2),
    ("kết nối mạng", re.compile(
        r"requests\.(get|post|put|patch|request|[Ss]ession)\b|urlopen|urlretrieve|http\.client"
        r"|socket\.(socket|create_connection|gethostbyname|getaddrinfo)|\b(httpx|aiohttp|urllib3|smtplib|ftplib)\."
        r"|from\s+(requests|httpx|aiohttp|urllib3|smtplib|ftplib)\b[\w.]*\s+import|import\s+(requests|httpx|aiohttp|urllib3)\s+as\b"), 1),
    ("webhook/kênh exfil", re.compile(r"discord(app)?\.com/api/webhooks|api\.telegram\.org/bot|hooks\.slack\.com|pastebin\.com"), 3),
    ("đọc credential/trình duyệt", re.compile(r"Login Data|Local State|cookies\.sqlite|\.ssh/id_|\.aws/credentials|wallet|browser_cookie3|win32crypt"), 3),
    ("thu thập thông tin máy", re.compile(r"getpass\.getuser|platform\.node|socket\.gethostname|os\.environ\b|os\.getenv"), 1),
    ("ghi/thực thi file tải về", re.compile(r"chmod\s*\(|\.exe['\"]|startfile|/tmp/|%TEMP%|APPDATA"), 1),
    ("gọi API hệ điều hành cấp thấp", re.compile(r"ctypes\.(windll|WinDLL|cdll|CDLL)|VirtualAlloc|CreateRemoteThread|WriteProcessMemory"), 2),
]

# Tool theo mức nghi ngờ. Mức cao hơn gồm luôn tool của mức thấp hơn.
TOOLS_BY_LEVEL = {
    "low": ["hash_lookup", "check_typosquat", "read_file"],   # Semgrep do code tự chạy ở mức này (react_loop)
    "medium": ["semgrep_scan", "guarddog_scan", "decode_string"],
    "high": ["fuzzy_similarity"],  # YARA chạy riêng sau báo cáo (agent/yara_post.py)
}
STEPS_BY_LEVEL = {"low": 4, "medium": 8, "high": 12}
LEVELS = ("low", "medium", "high")


def allowed_tools(level: str) -> list[str]:
    out: list[str] = []
    for lv in LEVELS[: LEVELS.index(level) + 1]:
        out += TOOLS_BY_LEVEL[lv]
    return out


def scan_code(root: Path) -> list[dict]:
    """Tìm lời gọi nhạy cảm trong file mã: [{signal, file, line, weight}]. Mỗi (nhãn, file) giữ 1 dòng đầu."""
    hits: list[dict] = []
    seen: set[tuple[str, str]] = set()
    files = [p for p in sorted(root.rglob("*")) if p.is_file() and not p.is_symlink()
             and p.suffix.lower() in CODE_SUFFIXES][:MAX_FILES_SCANNED]
    for f in files:
        rel = f.relative_to(root).as_posix()
        try:
            size = f.stat().st_size
            if size > BIG_FILE_BYTES:
                # Không bỏ qua im lặng: setnetwork từng được 0 điểm vì setup.py quá lớn (đo 24/12).
                hits.append({"signal": BIG_FILE_SIGNAL + (", chưa quét" if size > MAX_FILE_BYTES else ""),
                             "file": rel, "line": 0,
                             # Chưa quét được thì đủ để mở Semgrep/GuardDog (medium); đã quét thì chỉ cộng nhẹ.
                             "weight": 2 if size > MAX_FILE_BYTES else 1})
            if size > MAX_FILE_BYTES:
                continue
            lines = code_lines(f.read_text(encoding="utf-8", errors="replace"), f.suffix.lower())
        except OSError:
            continue
        for i, line in enumerate(lines, 1):
            for label, rx, w in PATTERNS:
                if (label, rel) not in seen and rx.search(line):
                    seen.add((label, rel))
                    hits.append({"signal": label, "file": rel, "line": i, "weight": w})
    hits.sort(key=lambda h: -h["weight"])
    return hits


def triage(meta: dict, root: Path) -> dict:
    """Tính mức nghi ngờ từ kết quả read_metadata (`meta`) và quét regex thư mục gói `root`."""
    signals: list[dict] = []
    score = 0
    sp = meta.get("setup_py") or {}
    if isinstance(sp, dict):
        cmd = sp.get("custom_install_commands") or (sp.get("setup_kwargs") or {}).get("cmdclass")
        if cmd:
            signals.append({"signal": "setup.py ghi đè lệnh cài đặt (cmdclass)", "file": sp.get("file", "setup.py"),
                            "line": 0, "weight": 3})
        if sp.get("suspicious_calls"):
            signals.append({"signal": "setup.py có lời gọi đáng ngờ: " + ", ".join(map(str, sp["suspicious_calls"]))[:150],
                            "file": sp.get("file", "setup.py"), "line": 0, "weight": 2})
    if meta.get("non_python_binaries"):
        signals.append({"signal": "có file nhị phân trong gói", "file": str(meta["non_python_binaries"][0]),
                        "line": 0, "weight": 2})
    iocs = meta.get("iocs_in_code") or []
    if iocs:
        signals.append({"signal": f"{len(iocs)} IOC (URL/IP/webhook) trong mã", "file": iocs[0].get("file", ""),
                        "line": iocs[0].get("line", 0), "weight": 2})
    code_hits = scan_code(root)
    signals += code_hits
    score = sum(s["weight"] for s in signals)
    # Tổ hợp mạnh: vừa giải mã/exec vừa gọi mạng hoặc exfil -> cao ngay.
    labels = {h["signal"] for h in code_hits}
    combo = bool(labels & {"exec/eval động", "giải mã chuỗi ẩn"}) and bool(
        labels & {"kết nối mạng", "webhook/kênh exfil", "chạy lệnh hệ thống"})
    level = "high" if score >= 8 or combo else "medium" if score >= 2 else "low"
    hot = []
    for s in signals:
        if s["file"] and s["file"] not in hot:
            hot.append(s["file"])
    return {
        "package": meta.get("name") or "",
        "level": level,
        "score": score,
        "combo": combo,
        "signals": signals[:MAX_HITS],
        "hot_files": hot[:5],
        "allowed_tools": allowed_tools(level),
        "max_steps": STEPS_BY_LEVEL[level],
    }


# Rule GuardDog gần như chỉ gặp trong mã độc. Đo trên 54 gói sạch của repo (GuardDog 3.2.0): không gói nào dính.
# Bỏ threat-process-memory và threat-process-injection-dll (24/12): trên bộ mở rộng 75 độc + 75 sạch, chúng không làm
# dừng sớm mẫu độc nào nhưng trúng 3 gói sạch (psutil, plumbum, posthog). GuardDog vẫn chạy và mô hình vẫn thấy.
# Không đếm số "issues": GuardDog 3.x tính cả rule "capability-*" (đọc file, gọi mạng...) là issue, nên
# keyring, pyyaml, python-dotenv đều có >= 2 issue dù là gói sạch.
STRONG_GUARDDOG = {
    "threat-setup-network-in-install", "threat-runtime-obfuscation-base64exec", "threat-runtime-obfuscation-chr",
    "threat-network-reverse-shell", "threat-network-exfil-sysinfo", "threat-network-dns-exfil",
    "threat-process-cryptomining", "threat-process-hooks", "threat-process-powershell-encoded",
    "threat-runtime-self-propagation",
}
# File tự chạy khi pip install hoặc import gói.
AUTORUN_FILES = {"setup.py", "__init__.py"}
# Mã trong các thư mục này không tự chạy khi cài hay import gói: cảnh báo ở đây vẫn là bằng chứng cho mô hình xem,
# nhưng không đủ để dừng sớm (rollbar, sentry_sdk là gói sạch bị dừng nhầm vì file trong tests/).
TEST_DIRS = {"test", "tests", "testing"}


def _in_tests(file: object) -> bool:
    return bool(TEST_DIRS & {p.lower() for p in str(file or "").replace("\\", "/").split("/")[:-1]})


def _only_in_tests(rule: dict) -> bool:
    """Mọi phát hiện của rule đều nằm trong thư mục test. Không biết file nào thì coi như không phải."""
    files = [f.get("file") for f in rule.get("findings") or [] if isinstance(f, dict)]
    return bool(files) and all(_in_tests(f) for f in files)


def _pep503(name: object) -> str:
    return re.sub(r"[-_.]+", "-", str(name or "")).lower().strip()


def _osv_malicious(tr: dict, output: dict) -> list[str]:
    """Mã MAL- của OSV, chỉ khi truy vấn đúng tên gói đang phân tích (mô hình có thể tra nhầm gói khác)."""
    osv = output.get("osv")
    if not isinstance(osv, dict):
        return []
    queried, pkg = _pep503(str(osv.get("query") or "").split("==")[0]), _pep503(tr.get("package"))
    if queried and pkg and queried != pkg:
        return []
    return [str(i) for i in osv.get("malicious_ids") or [] if str(i).upper().startswith("MAL-")]


def _guarddog_threats(output: dict) -> list[str]:
    """Tên rule GuardDog bị kích hoạt, bỏ nhóm "capability-*" (chỉ mô tả khả năng, gói sạch nào cũng có)."""
    return [str(r.get("rule", "")) for r in output.get("triggered_rules") or []
            if isinstance(r, dict) and r.get("rule") and not str(r["rule"]).startswith("capability-")]


def escalate(tr: dict, tool: str, output: object) -> str | None:
    """Kết quả tool cho thấy dấu hiệu mạnh hơn mức hiện tại thì nâng mức. Trả mức mới hoặc None."""
    if not isinstance(output, dict) or tr["level"] == "high":
        return None
    strong = weak = False
    if tool == "semgrep_scan":
        n = output.get("total_findings") or 0
        strong = n >= 3 or any(str(r.get("severity", "")).upper() == "ERROR" for r in output.get("rules") or []
                               if isinstance(r, dict))
        weak = n > 0
    elif tool == "guarddog_scan":
        threats = _guarddog_threats(output)
        strong = len(threats) >= 2 or bool(set(threats) & STRONG_GUARDDOG)
        weak = bool(threats)
    elif tool == "hash_lookup":
        strong = bool(_osv_malicious(tr, output))
    elif tool == "decode_string":
        strong = bool(output.get("iocs"))
    new = "high" if strong else ("medium" if weak and tr["level"] == "low" else None)
    if new and LEVELS.index(new) > LEVELS.index(tr["level"]):
        tr["level"] = new
        tr["allowed_tools"] = allowed_tools(new)
        tr["max_steps"] = STEPS_BY_LEVEL[new]
        return new
    return None


def decisive(tr: dict, tool: str, output: object) -> str | None:
    """Kết quả tool đã đủ xác định gói độc: trả lý do để dừng sớm và xuất báo cáo, không gọi các tool
    còn lại. None = chưa đủ. Đủ khi OSV có mã MAL- cho đúng gói, hoặc triage high VÀ scanner xác nhận:
    - Semgrep: rule ERROR kèm loại hành vi, nằm trong file tự chạy (setup.py, __init__.py);
    - GuardDog: rule thuộc STRONG_GUARDDOG.
    Cảnh báo chỉ nằm trong thư mục test thì không tính.
    Riêng OSV: vòng ReAct còn đòi thêm bằng chứng trong mã rồi mới dừng (react_loop, `lookup_why`).
    Dừng sớm nhầm thì gói sạch bị kết luận độc, nên thà để agent chạy thêm một tool còn hơn."""
    if not isinstance(output, dict):
        return None
    if tool == "hash_lookup" and (ids := _osv_malicious(tr, output)):
        return f"OSV xác nhận gói độc ({', '.join(ids[:3])})"
    if tr.get("level") != "high":   # scanner chỉ đủ khi triage tĩnh cũng đã thấy dấu hiệu mạnh
        return None
    if tool == "semgrep_scan":
        for r in output.get("rules") or []:
            if not isinstance(r, dict) or str(r.get("severity", "")).upper() != "ERROR" or not r.get("behavior"):
                continue
            for f in r.get("findings") or []:
                file = str(f.get("file", "")) if isinstance(f, dict) else ""
                if file.replace("\\", "/").rsplit("/", 1)[-1] in AUTORUN_FILES and not _in_tests(file):
                    return f"triage high + rule Semgrep ERROR {r.get('rule')} ({r['behavior']})"   # không kèm tên file: do mẫu đặt
    if tool == "guarddog_scan":
        hits = _guarddog_threats({"triggered_rules": [r for r in output.get("triggered_rules") or []
                                                      if isinstance(r, dict) and not _only_in_tests(r)]})
        hits = [t for t in hits if t in STRONG_GUARDDOG]
        if hits:
            return f"triage high + rule GuardDog {', '.join(hits[:3])}"
    return None
