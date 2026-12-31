"""Vòng ReAct tối thiểu: Thought -> Action -> Observation, giới hạn số bước, ghi log .jsonl.

Luồng một lần chạy:
1. Tính SHA-256 gói (đọc byte, không chạy), giải nén an toàn vào thư mục tạm riêng.
2. Lặp tối đa `max_steps`: gọi LLM -> parse JSON {thought, action, action_input}
   -> gọi tool qua Registry (allowlist) -> rút gọn output -> bọc <data> -> Observation.
3. Khi mô hình trả `final_answer` (hoặc hết bước) -> chuẩn hoá báo cáo, loại nhận định
   không có bằng chứng sang `unknowns`, ghi báo cáo JSON.
4. Mỗi bước ghi một dòng vào logs/<timestamp>_<package>.jsonl:
   {step, thought, action, action_input, observation_summary, tokens, ms}; bước final_answer và
   bước lỗi định dạng có thêm `raw` (nguyên văn phản hồi của mô hình, tối đa RAW_LOG_CHARS ký tự).
5. final_answer thiếu verdict hợp lệ -> nhắc lại một lần (action "final_answer_invalid" trong log);
   vẫn thiếu thì báo cáo ghi stats.verdict_missing = true thay vì lặng lẽ coi là suspicious.
6. Tool chưa sẵn sàng (thiếu mô hình ML, chỉ mục fuzzy, bộ mẫu YARA) bị ẩn khỏi prompt; danh sách
   ghi ở stats.tools_unavailable.
7. Chống SLM sa đà: read_file tối đa `max_read_file` lần; sau SCAN_NUDGE_AFTER bước mà chưa thử
   guarddog_scan/semgrep_scan thì nhắc; gọi trùng 3 lần liên tiếp thì rút ngắn còn 2 bước (early_stop); thông báo "sắp hết bước" từ bước áp chót để còn chỗ nhắc lại
   final_answer.
8. Lịch sử hội thoại chỉ được rút gọn khi ước lượng sắp vượt num_ctx, và rút gọn VĨNH VIỄN (sửa
   ngay trong messages) để phần đầu prompt giữ nguyên giữa các bước -> Ollama dùng lại KV cache.
9. Khi bật triage: tool đưa bằng chứng có mã E1, E2... (agent/evidence.py), mô hình chỉ trả verdict và mô tả ngắn
   kèm mã E; code điền file, dòng, IOC, họ, ATT&CK và dựng YARA sau báo cáo.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from difflib import SequenceMatcher
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from agent import prompts, verify
from agent.attack import TECHNIQUES, attack_hints, check_attack
from agent.llm import LLM, LLMReply
from agent.memory import PeakMemory, llm_memory
from tools.common import COMMON_DOMAINS, is_internal_ip_host, url_parts
from agent import guard as guard_benign
from agent.behaviors import compose as compose_behaviors
from agent.evidence import STATIC, Ledger
from agent.triage import decisive as triage_decisive
from agent.yara_post import run_post_yara
from agent.triage import escalate as triage_escalate
from agent.triage import triage as run_triage
from tools.decode_string import decode_near
from tools.registry import FINAL_ANSWER_TOOL, TOOLS, Registry
from tools.safe_extract import ExtractionError, Limits, extracted, package_root

FINAL = "final_answer"
VERDICTS = {"malicious", "suspicious", "benign"}
CONFIDENCES = {"high", "medium", "low"}
KEEP_FULL_OBSERVATIONS = 3     # khi phải rút gọn: giữ nguyên 3 Observation mới nhất
OLD_OBSERVATION_CHARS = 400
DECODED_CHARS = 900            # phần chuỗi đã giải mã đưa cho mô hình ở bước kiểm chứng
CHARS_PER_TOKEN = 2.5          # ước lượng thận trọng (tiếng Việt + JSON tốn token hơn tiếng Anh)
CTX_FILL = 0.75                # chỉ dùng 75% num_ctx cho lịch sử, phần còn lại cho câu trả lời
TRIMMED_MARK = "\n... (Observation cũ đã rút gọn)"
_PLACEHOLDERS = {"", "unknown", "none", "null", "n/a", "na", "không rõ", "chưa rõ", "không có", "-"}


def is_placeholder(v: object) -> bool:
    """Ô mô hình điền cho có ("unknown", "none", "<luật ...>") coi như để trống."""
    t = str(v or "").strip()
    return t.lower() in _PLACEHOLDERS or (t.startswith("<") and t.endswith(">") and "\n" not in t)
SCANNERS = ("guarddog_scan", "semgrep_scan")
IOC_NEAR_MATCH = 0.95         # IOC mô hình chép gần trùng một IOC trong output tool thì thay bằng giá trị gốc
# Thứ tự gợi ý khi mô hình gọi lặp: tra hash (OSV MAL-) trước, rồi quét, rồi các tool phân loại.
PRIORITY_TOOLS = ("hash_lookup", "guarddog_scan", "semgrep_scan", "fuzzy_similarity", "yara_generate_test")
DUP_STOP_STREAK = 3           # gọi trùng liên tiếp chừng này lần thì rút ngắn còn 2 bước để trả final_answer
TRIAGE_DUP_LIMIT = 2          # luồng triage: tổng số lần gọi trùng, tới đây thì chỉ còn một bước để kết luận
SCAN_NUDGE_AFTER = 3           # sau bước này mà chưa thử tool quét nào thì nhắc
# Tool không tốn token, code tự chạy bù sau khi đã kết luận malicious để có đủ ATT&CK, IOC, họ và YARA.
POST_TOOLS = ("semgrep_scan", "fuzzy_similarity")
RAW_LOG_CHARS = 2000           # lưu nguyên văn phản hồi của mô hình vào log (final_answer, lỗi định dạng)


# ---------------- tiện ích ----------------

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def safe_name(s: str) -> str:
    s = re.sub(r"\.(tar\.gz|tgz|tar\.bz2|tar\.xz|tar|whl|zip)$", "", s, flags=re.I)
    return re.sub(r"[^A-Za-z0-9._-]", "_", s)[:80] or "package"


def parse_action(text: str) -> dict:
    """Parse phản hồi của mô hình thành {thought, action, action_input}. Ném ValueError nếu hỏng."""
    t = text.strip()
    t = re.sub(r"^```(?:json)?\s*|\s*```$", "", t)
    start, end = t.find("{"), t.rfind("}")
    if start < 0 or end <= start:
        raise ValueError("không có object JSON")
    try:
        obj = json.loads(t[start:end + 1])
    except json.JSONDecodeError as e:
        raise ValueError(f"JSON lỗi: {e.msg}") from e
    if not isinstance(obj, dict):
        raise ValueError("JSON không phải object")
    action = obj.get("action")
    if (not isinstance(action, str) or not action) and "verdict" in obj:
        # SLM nhỏ hay trả thẳng object báo cáo, quên bọc {"action": "final_answer", "action_input": ...}
        # (gặp ở lượt buộc final_answer khi chạy six với qwen2.5:3b). Có "verdict" thì coi là final_answer.
        return {"thought": str(obj.get("thought", "")), "action": "final_answer",
                "action_input": {k: v for k, v in obj.items() if k != "thought"}, "obj": obj}
    if not isinstance(action, str) or not action:
        raise ValueError("thiếu khoá 'action'")
    ai = obj.get("action_input", {})
    if ai is None:
        ai = {}
    return {"thought": str(obj.get("thought", "")), "action": action.strip(), "action_input": ai, "obj": obj}


def parse_native_reply(reply: LLMReply) -> tuple[dict, bool]:
    """Parse phản hồi ở chế độ native tool calling của Ollama. Trả (act, used_tool_call)."""
    tcs = getattr(reply, "tool_calls", None) or []
    if tcs:
        tc = tcs[0] if isinstance(tcs[0], dict) else {}
        fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
        name = str(fn.get("name") or "").strip()
        if not name:
            raise ValueError("tool_call thiếu tên hàm")
        raw_args = fn.get("arguments", {})
        if isinstance(raw_args, str):
            try:
                args = json.loads(raw_args) if raw_args.strip() else {}
            except json.JSONDecodeError as e:
                raise ValueError(f"arguments không phải JSON: {e.msg}") from e
        elif raw_args is None:
            args = {}
        elif isinstance(raw_args, dict):
            args = raw_args
        else:
            raise ValueError("arguments phải là object JSON")
        if not isinstance(args, dict):
            raise ValueError("arguments phải là object JSON")
        return {"thought": str(reply.content or "").strip(), "action": name, "action_input": args,
                "obj": {"thought": reply.content or "", "action": name, "action_input": args}}, True
    try:
        return parse_action(reply.content), False
    except ValueError as err:
        obj = _as_dict(reply.content)
        if obj and any(k in obj for k in REPORT_KEYS):
            return {"thought": "", "action": FINAL, "action_input": obj, "obj": obj}, False
        raise err


BEHAVIOR_TYPES = {"stealer", "downloader_dropper", "reverse_shell", "cryptominer",
                  "dependency_confusion_beacon", "other"}
# Nhãn chung chung mô hình hay điền vào family.name thay cho tên họ/chiến dịch (so sau khi chuẩn hoá).
GENERIC_FAMILY_NAMES = {"malware", "malicious", "malicious package", "malicious code", "trojan", "virus",
                        "generic", "suspicious", "pypi malware", "python malware", "supply chain",
                        "supply chain attack", "typosquat", "typosquatting", "none", "n a"}
REPORT_KEYS = ("package", "verdict", "family", "behavior_type", "behaviors", "iocs", "attack", "yara_rule", "unknowns")
_VERDICT_ALIASES = {
    "malicious": "malicious", "malware": "malicious", "độc": "malicious", "độc hại": "malicious",
    "suspicious": "suspicious", "nghi ngờ": "suspicious", "đáng ngờ": "suspicious",
    "benign": "benign", "clean": "benign", "safe": "benign", "lành": "benign", "lành tính": "benign",
    "sạch": "benign", "an toàn": "benign",
}


def _as_dict(v: object) -> dict | None:
    """Chuỗi JSON (kể cả bọc ```json) -> dict; dict giữ nguyên; còn lại None."""
    if isinstance(v, dict):
        return v
    if isinstance(v, str) and "{" in v:
        t = re.sub(r"^```(?:json)?\s*|\s*```$", "", v.strip())
        s, e = t.find("{"), t.rfind("}")
        try:
            obj = json.loads(t[s:e + 1])
        except (json.JSONDecodeError, ValueError):
            return None
        return obj if isinstance(obj, dict) else None
    return None


def extract_report(act: dict) -> tuple[dict, str]:
    """Lấy báo cáo từ phản hồi final_answer, chấp nhận các kiểu SLM hay viết lệch:
    action_input là chuỗi JSON; báo cáo bọc trong "report"/"final_answer"/"answer";
    hoặc các khoá báo cáo đặt ngay cạnh "action". Trả (báo cáo, cách tìm thấy)."""
    ai = _as_dict(act.get("action_input"))
    if ai is not None:
        if any(k in ai for k in REPORT_KEYS):
            return ai, "action_input" if isinstance(act.get("action_input"), dict) else "action_input_string"
        for wrap in ("report", "final_answer", "answer", "result"):
            inner = _as_dict(ai.get(wrap))
            if inner and any(k in inner for k in REPORT_KEYS):
                return inner, f"action_input.{wrap}"
    obj = act.get("obj") or {}
    top = {k: obj[k] for k in REPORT_KEYS if k in obj}
    if top:
        return top, "top_level"
    for wrap in ("report", "final_answer", "answer", "result"):
        inner = _as_dict(obj.get(wrap))
        if inner and any(k in inner for k in REPORT_KEYS):
            return inner, wrap
    return {}, "missing"


def normalize_verdict(v: object) -> tuple[str | None, str | None]:
    """(label, confidence) hợp lệ hoặc None. Nhận cả "verdict": "benign" và nhãn tiếng Việt."""
    if isinstance(v, str):
        label, conf = v, None
    elif isinstance(v, dict):
        label, conf = v.get("label"), v.get("confidence")
    else:
        return None, None
    text = str(label or "").strip().lower()
    lab = _VERDICT_ALIASES.get(text)
    if lab is None and text and not re.search(r"(?<!\w)(không|chưa|not|non|no)(?!\w)", text):
        # Viết lệch kiểu "benign (low)", "Kết luận: lành tính": nhận nếu chỉ khớp ĐÚNG MỘT nhãn.
        # Chép nguyên "malicious|suspicious|benign" từ schema khớp nhiều nhãn -> vẫn coi là thiếu;
        # có từ phủ định ("không độc") cũng bỏ, tránh đọc ngược nghĩa.
        hits = {v for k, v in _VERDICT_ALIASES.items() if re.search(rf"(?<!\w){re.escape(k)}(?!\w)", text)}
        lab = hits.pop() if len(hits) == 1 else None
    c = str(conf or "").strip().lower()
    return lab, c if c in CONFIDENCES else None


IOC_RE = re.compile(r"(?:https?|wss?|ftp)://[^\s\"'<>`\\]+|\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b")
CUT_MARK_RE = re.compile(r"\s*(?:…|\.\.\.)?\s*[\(\[]?\s*(?:cắt|截|truncated)[^\)\]]*[\)\]]?\s*$|\s*(?:…|\.\.\.)\s*$")
MAX_IOC_EXTEND = 400


def iocs_in(obj: object, out: set[str] | None = None) -> set[str]:
    """Mọi chuỗi dạng URL/IP xuất hiện NGUYÊN VẸN trong output gốc của tool (trước khi rút gọn)."""
    out = set() if out is None else out
    if isinstance(obj, str):
        out.update(m.rstrip(".,;)") for m in IOC_RE.findall(obj))
    elif isinstance(obj, dict):
        for v in obj.values():
            iocs_in(v, out)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            iocs_in(v, out)
    return out


def repair_ioc(value: str, seen: set[str]) -> tuple[str, bool]:
    """IOC mô hình chép từ Observation đã bị cắt (kèm '…(cắt)', đôi khi bị dịch thành '截').
    Bỏ dấu cắt; nếu đúng MỘT IOC đầy đủ trong output tool bắt đầu bằng phần còn lại thì thay bằng nó.
    Trả (giá trị, có_dấu_cắt_chưa_khôi_phục)."""
    v = str(value).strip()
    cleaned = CUT_MARK_RE.sub("", v).strip()
    if cleaned in seen:
        return cleaned, False
    if len(cleaned) >= 12:
        cands = [x for x in seen if x.startswith(cleaned)]
        if len(cands) == 1:
            return cands[0], False
        # Mô hình chép sai vài ký tự giữa một IOC dài (log suyo Buổi 6: webhook mất "V1"): nếu đúng MỘT IOC
        # trong output tool cùng host và gần như trùng thì dùng giá trị gốc.
        if len(cleaned) >= 24:
            host = _ioc_host(cleaned)
            near = [x for x in seen if _ioc_host(x) == host and abs(len(x) - len(cleaned)) <= 6
                    and SequenceMatcher(None, x, cleaned).ratio() >= IOC_NEAR_MATCH]
            if len(near) == 1:
                return near[0], False
    return cleaned, cleaned != v


def _ioc_host(v: str) -> str:
    return url_parts(v)[0] if "://" in v else v.split("/")[0].lower()


def _pep503(name: str) -> str:
    return re.sub(r"[-_.]+", "-", str(name)).lower().strip()


def _cut(s: str, n: int) -> str:
    """Cắt chuỗi ở vị trí n nhưng không cắt ngang URL/IP: nếu n rơi vào giữa một IOC thì giữ trọn IOC."""
    if len(s) <= n:
        return s
    for m in IOC_RE.finditer(s):
        if m.start() < n < m.end() and m.end() - n <= MAX_IOC_EXTEND:
            n = m.end()
            break
    return s[:n]


# Mô hình hay ghi tên dịch vụ/công cụ gốc thay vì tên tool trong allowlist ("Semgrep", "OSV"...).
TOOL_ALIASES = {
    "semgrep": "semgrep_scan", "guarddog": "guarddog_scan", "metadata": "read_metadata",
    "setup.py": "read_metadata", "pkg-info": "read_metadata", "readfile": "read_file", "file": "read_file",
    "osv": "hash_lookup", "virustotal": "hash_lookup", "vt": "hash_lookup", "otx": "hash_lookup",
    "alienvault": "hash_lookup", "pypi": "hash_lookup", "malwarebazaar": "hash_lookup", "hash": "hash_lookup",
    "typosquat": "check_typosquat", "decode": "decode_string", "base64": "decode_string",
    "ssdeep": "fuzzy_similarity", "tlsh": "fuzzy_similarity", "fuzzy": "fuzzy_similarity",
    "yara": "yara_generate_test",
}


def canonical_tool(name: object, known: set[str]) -> str:
    """'Semgrep' / 'semgrep scan' / 'OSV' -> tên tool trong allowlist; không đoán được thì trả nguyên."""
    raw = str(name or "").strip()
    key = raw.lower().replace("-", "_").replace(" ", "_")
    if key in known:
        return key
    k2 = key.replace("_", "")
    for alias, tool in TOOL_ALIASES.items():
        if k2 == alias.replace("_", "").replace("-", "") or k2 == tool.replace("_", ""):
            return tool
    for tool in known:  # "semgrep_scan_result" -> semgrep_scan
        if key.startswith(tool):
            return tool
    return raw


def _norm_rel(p: object) -> str:
    return str(p or "").replace("\\", "/").strip().lstrip("./").strip("/")


_URL_RE = re.compile(r"^(?:https?|wss?|ftp)://[^\s/]+\S*$", re.I)
_IP_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?$")
_DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\.?$", re.I)
_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
# Đoạn mã hoặc dòng lệnh: lời gọi hàm có đối số, gán tham số, hoặc bắt đầu bằng lệnh shell.
_CODE_RE = re.compile(r"\w\([^)]*[,=][^)]*\)|\w\(\s*\)|\b\w+=\w|^\s*(?:powershell|cmd(?:\.exe)?|curl|wget|bash|sh|python3?|"
                      r"subprocess|os\.system|exec|eval)\b|\s-(?:Command|Uri|OutFile|c)\s", re.I)


def _bare_common_host(v: str) -> bool:
    """URL/tên miền chỉ gồm một tên miền phổ biến, không có đường dẫn: 'https://github.com/', 'pypi.org'.
    URL có đường dẫn ('https://github.com/u/r/releases/x.exe') vẫn có thể là nơi tải payload nên giữ lại."""
    m = re.match(r"^(?:(?:https?|wss?|ftp)://)?([^/\s?#]+)/*$", v.strip(), re.I)
    if not m:
        return False
    host = m.group(1).lower().rstrip(".").split(":")[0]
    return host in COMMON_DOMAINS or host.removeprefix("www.") in COMMON_DOMAINS


# IOC path không có "/" nhưng vẫn là giá trị cụ thể: tên file payload (CBLines.exe, ma_IN.index) hoặc
# file ẩn trong thư mục home (.profile, .kh). Giới hạn đuôi để "requests.post", "os.environ" không lọt.
_FILENAME_RE = re.compile(
    r"^[\w\-. ]{1,80}\.(?:exe|dll|scr|msi|ps1|bat|cmd|vbs|js|jar|sh|py|pyc|pyz|pyw|bin|elf|so|dylib|apk|"
    r"zip|rar|7z|tar|gz|tgz|txt|log|json|db|sqlite|dat|ini|cfg|conf|key|pem|index|lnk|plist|service|desktop)$",
    re.I)
_DOTFILE_RE = re.compile(r"^\.[A-Za-z0-9_][\w\-.]{0,40}$")


def ioc_problem(ioc_type: object, value: object) -> str | None:
    """IOC phải là GIÁ TRỊ cụ thể, không phải tên biến (vd. 'full_url') hay mô tả. Trả lý do nếu không hợp lệ."""
    v = str(value or "").strip()
    t = str(ioc_type or "").strip().lower()
    if not v:
        return "giá trị rỗng"
    if not (_URL_RE.match(v) and " " not in v) and _CODE_RE.search(v):
        return "là đoạn mã/lệnh, không phải IOC; trích riêng URL/IP/tên miền trong đó"
    if _bare_common_host(v):
        return "chỉ là tên miền phổ biến (github.com, pypi.org...) không kèm đường dẫn, không dùng làm IOC được"
    if t in ("url", "webhook", "ip", "domain", ""):
        host = url_parts(v if "://" in v else "//" + v)[0]
        if is_internal_ip_host(host):
            return "IP nội bộ/không định tuyến ra Internet (vd. 10.x, 127.x, 192.168.x), không phải IOC"
    if t in ("url", "webhook"):
        return None if _URL_RE.match(v) else "không phải URL đầy đủ (thiếu http(s)://...)"
    if t == "ip":
        ok = bool(_IP_RE.match(v)) and all(0 <= int(x) <= 255 for x in v.split(":")[0].split("."))
        return None if ok else "không phải địa chỉ IP"
    if t == "domain":
        return None if _DOMAIN_RE.match(v) or _URL_RE.match(v) else "không phải tên miền"
    if t == "path":
        ok = "/" in v or "\\" in v or v.startswith("~") or bool(_DOTFILE_RE.match(v) or _FILENAME_RE.match(v))
        return None if ok else "không phải đường dẫn hay tên file"
    if t == "token":
        ok = (len(v) >= 16 and " " not in v and not _IDENT_RE.match(v)) or len(v) >= 24
        return None if ok else "quá ngắn hoặc giống tên biến"
    # loại khác/không ghi: chỉ chặn trường hợp rõ ràng là tên biến
    return "giống tên biến, không phải giá trị" if _IDENT_RE.match(v) and len(v) < 32 else None


_LEAKED_KEY_RE = re.compile(r"^\s*['\"]?(?:iocs|attack|unknowns|yara_rule|family|verdict)['\"]?\s*:", re.I)


def salvage_flat_report(f: dict) -> tuple[dict, int]:
    """Sửa báo cáo SLM viết vỡ cấu trúc (log suyo): chuỗi `"iocs': [{"` lọt vào mảng behaviors, còn
    các trường của IOC (type/value/evidence) hoặc ATT&CK (id/name/evidence) nằm ở tầng ngoài cùng.
    Gom các trường lạc về đúng mảng, bỏ mảnh khoá bị lọt. Trả (báo cáo đã sửa, số chỗ đã sửa)."""
    f = dict(f)
    fixed = 0
    if isinstance(f.get("behaviors"), list):
        kept = [b for b in f["behaviors"] if not (isinstance(b, str) and _LEAKED_KEY_RE.match(b))]
        fixed += len(f["behaviors"]) - len(kept)
        f["behaviors"] = kept
    ev = f.get("evidence")
    if isinstance(f.get("value"), str) and f["value"].strip() and not f.get("iocs"):
        f["iocs"] = [{"type": str(f.get("type", "")), "value": f["value"], "evidence": ev}]
        fixed += 1
    elif isinstance(f.get("id"), str) and re.fullmatch(r"T\d{4}(?:\.\d{3})?", f["id"].strip()) and not f.get("attack"):
        f["attack"] = [{"id": f["id"].strip(), "name": str(f.get("name", "")),
                        "evidence": ev if isinstance(ev, str) else json.dumps(ev, ensure_ascii=False, default=str)}]
        fixed += 1
    return f, fixed


_CJK_RE = re.compile(r"[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uac00-\ud7af]")


def has_cjk(obj: object) -> bool:
    """Báo cáo có chữ Trung/Nhật/Hàn (qwen hay chuyển sang tiếng Trung, log pyaacv/suyo Buổi 6)."""
    return bool(_CJK_RE.search(json.dumps(obj, ensure_ascii=False, default=str)))


def is_degenerate(text: str, done_reason: str = "") -> bool:
    """Phản hồi hỏng kiểu SLM hay gặp: bị cắt vì chạm num_predict, hoặc lặp đi lặp lại một đoạn
    (vd. chuỗi hex 'F4 8B 55 10 ...' trong luật YARA). Lặp: đoạn 40 ký tự cuối xuất hiện ≥ 4 lần."""
    if done_reason == "length":
        return True
    t = text.rstrip()
    if len(t) < 400:
        return False
    tail = t[-40:]
    return t.count(tail) >= 4 or len(set(t[-300:].split())) <= 12


def compact(obj: object, max_chars: int, max_lines: int) -> str:
    """Rút gọn output tool trước khi đưa lại cho SLM: mỗi khoá cấp 1 một dòng JSON gọn
    (tiết kiệm token hơn indent), mỗi dòng tối đa nửa ngân sách, rồi giới hạn dòng/ký tự."""
    def dump(v: object) -> str:
        return json.dumps(v, ensure_ascii=False, separators=(",", ":"), default=str)

    per_line = max(max_chars // 2, 80)
    if isinstance(obj, dict):
        lines = []
        for k, v in obj.items():
            ln = f"{dump(k)}: {dump(v)}"
            lines.append(ln if len(ln) <= per_line else _cut(ln, per_line) + "…(cắt)")
    else:
        lines = [dump(obj)]
    if len(lines) > max_lines:
        lines = lines[:max_lines] + [f"... (cắt {len(lines) - max_lines} dòng)"]
    s = "\n".join(lines)
    if len(s) > max_chars:
        s = _cut(s, max_chars) + "… (cắt)"
    return s


# ---------------- agent ----------------

@dataclass
class AgentConfig:
    max_steps: int = 12
    max_read_file: int = 3
    max_yara_calls: int = 3
    observation_max_chars: int = 2000
    observation_max_lines: int = 40
    prompt_injection_guard: bool = True
    native_tool_calling: bool = False
    verdict_floor: bool = True      # có bằng chứng mạnh thì không cho kết luận benign (agent/guard.py); chỉ dùng khi bật triage
    verdict_promote: bool = True    # suspicious + bằng chứng mạnh (guard.PROVEN) thì kết luận malicious; chỉ dùng khi bật triage
    verdict_clear: bool = True      # suspicious mà không tool nào thấy gì thì hạ xuống benign/low (guard.clearable)
    static_facts: bool = True       # chạy tools/static_facts.py sau kết luận của mô hình
    triage: bool = False            # True: chạy read_metadata + triage trước, chỉ mở tool theo mức nghi ngờ
    logs_dir: Path = Path("logs")
    reports_dir: Path = Path("reports")
    temp_root: Path | None = None
    limits: Limits = field(default_factory=Limits)
    tool_config: dict[str, dict] = field(default_factory=dict)
    zip_password: bytes | None = None

    @classmethod
    def from_config(cls, cfg: dict) -> "AgentConfig":
        from tools.registry import tool_config_from
        from tools.safe_extract import limits_from_config
        a, paths = cfg.get("agent", {}), cfg.get("paths", {})
        pw = cfg.get("extract", {}).get("sample_zip_password")
        tr = cfg.get("extract", {}).get("temp_root")
        return cls(
            max_steps=int(a.get("max_steps", 12)),
            max_read_file=int(a.get("max_read_file", 3)),
            max_yara_calls=int(a.get("max_yara_calls", 3)),
            observation_max_chars=int(a.get("observation_max_chars", 2000)),
            observation_max_lines=int(a.get("observation_max_lines", 40)),
            prompt_injection_guard=bool(a.get("prompt_injection_guard", True)),
            native_tool_calling=bool(a.get("native_tool_calling", False)),
            triage=bool(a.get("triage", False)),
            verdict_floor=bool(a.get("verdict_floor", True)),
            verdict_promote=bool(a.get("verdict_promote", True)),
            verdict_clear=bool(a.get("verdict_clear", True)),
            static_facts=bool(a.get("static_facts", True)),
            logs_dir=Path(paths.get("logs", "logs")),
            reports_dir=Path(paths.get("reports", "reports")),
            temp_root=Path(tr) if tr else None,
            limits=limits_from_config(cfg),
            tool_config=tool_config_from(cfg),
            zip_password=str(pw).encode() if pw else None,
        )


@dataclass
class RunResult:
    report: dict
    log_path: Path
    report_path: Path | None


class ReactAgent:
    def __init__(self, llm: LLM, config: AgentConfig | None = None, registry_factory=Registry) -> None:
        self.llm = llm
        self.cfg = config or AgentConfig()
        self.registry_factory = registry_factory

    # ----- log -----
    def _open_log(self, pkg: str) -> tuple[Path, object]:
        self.cfg.logs_dir.mkdir(parents=True, exist_ok=True)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        path = self.cfg.logs_dir / f"{ts}_{pkg}.jsonl"
        return path, open(path, "w", encoding="utf-8")

    @staticmethod
    def _log(fh, **rec) -> None:
        fh.write(json.dumps(rec, ensure_ascii=False, default=str) + "\n")
        fh.flush()

    # ----- chạy -----
    def analyze(self, package_path: str | Path) -> RunResult:
        package_path = Path(package_path)
        pkg = safe_name(package_path.name)
        t_start = time.perf_counter()
        log_path, fh = self._open_log(pkg)
        try:
            sha = sha256_file(package_path) if package_path.is_file() else ""
            with PeakMemory() as mem:
                try:
                    with extracted(package_path, self.cfg.temp_root, self.cfg.limits, self.cfg.zip_password) as ex:
                        root = package_root(ex.root)
                        warnings = list(ex.warnings)
                        report = self._loop(root, package_path.name, fh, warnings, sha)
                        # Không báo tiền tố cho mô hình (nó sẽ chép tiền tố vào đường dẫn); chỉ ghi vào báo cáo.
                        if root != ex.root.resolve():
                            report["stats"]["package_subdir"] = root.relative_to(ex.root.resolve()).as_posix()
                        report["package"]["files_count"] = len(ex.files)
                except ExtractionError as e:
                    self._log(fh, step=0, thought="", action="safe_extract", action_input={"file": package_path.name},
                              observation_summary=f"error: {e}", tokens=0, ms=0)
                    report = self._empty_report(unknowns=[f"không giải nén được gói: {e}"])
                    report["verdict"] = {"label": "suspicious", "confidence": "low"}
            report["package"]["sha256"] = sha
            report["stats"]["seconds"] = round(time.perf_counter() - t_start, 2)
            report["stats"].update(mem.result())
            report["stats"].update(llm_memory(self.llm))
            report["log_file"] = str(log_path)
        finally:
            fh.close()
        report_path = self._write_report(report, log_path)
        return RunResult(report, log_path, report_path)

    def _loop(self, root: Path, filename: str, fh, extract_warnings: list[str], sha: str = "") -> dict:
        reg = self.registry_factory(root=root, tool_config=self.cfg.tool_config,
                                    runtime={"_package_sha256": sha})
        unavailable: dict[str, str] = dict(getattr(reg, "unavailable", {}) or {})
        guard = self.cfg.prompt_injection_guard
        native = self.cfg.native_tool_calling
        ollama_tools = reg.ollama_tools(include_final=True) if native else None
        use_triage = self.cfg.triage and not native and "read_metadata" in reg.names()
        tri: dict | None = None
        pre_meta: dict = {}
        ledger: Ledger | None = None
        if use_triage:
            # Bước tĩnh, không tốn token: đọc metadata rồi phân loại sơ bộ để agent chọn tool có chủ đích.
            t_meta = time.perf_counter()
            res0 = reg.call("read_metadata", {"path": "."})
            pre_meta = res0.output if res0.ok and isinstance(res0.output, dict) else {}
            tri = run_triage(pre_meta, root)
            ledger = Ledger(root, str(pre_meta.get("name") or ""))
            first_ev = ledger.render(ledger.add_triage(pre_meta, tri))
            self._log(fh, step=0, thought="triage tự động (không dùng LLM)", action="read_metadata",
                      action_input={"path": "."}, observation_summary=compact(tri, 1500, 30) + "\n" + first_ev, tokens=0,
                      ms=int((time.perf_counter() - t_meta) * 1000), tool_ms=res0.ms)
            sys_msg = prompts.triage_system_prompt(prompts.filter_tools(reg.describe(), tri["allowed_tools"]), unavailable)
        else:
            sys_msg = prompts.native_system_prompt() if native else prompts.system_prompt(reg.describe(), unavailable)
        messages: list[dict] = [
            {"role": "system", "content": sys_msg},
            {"role": "user", "content": prompts.task_prompt(filename, guard, triage=use_triage)},
        ]
        if tri is not None:
            view = {k: tri[k] for k in ("level", "hot_files")}
            # IOC đã có trong danh sách bằng chứng, không lặp lại trong metadata.
            brief = {k: v for k, v in pre_meta.items() if k != "iocs_in_code" and v not in (None, "", [], {})}
            messages[-1]["content"] += "\n" + prompts.triage_observation(
                compact(brief, self.cfg.observation_max_chars, self.cfg.observation_max_lines),
                compact(view, 600, 10), guard, first_ev)
        if extract_warnings:
            messages[-1]["content"] += "\n" + prompts.observation_prompt(
                compact({"extract_warnings": extract_warnings[:20]}, 1000, 25), guard)

        stats = {"steps": 0, "tool_calls": 0, "tool_errors": 0, "format_errors": 0, "final_retries": 0,
                 "unavailable_calls": 0, "context_trims": 0, "read_file_capped": 0, "yara_capped": 0, "scan_nudges": 0,
                 "duplicate_calls": 0, "final_revisions": 0, "early_stop": False, "forced_final": False, "llm_errors": 0,
                 "degenerate_replies": 0,
                 "tokens": 0, "seconds": 0,
                 "tools_unavailable": sorted(unavailable)}
        called_ok: set[str] = set()
        attempted: set[str] = set()
        read_file_calls = 0
        yara_calls = 0
        dup_streak = 0
        llm_failed = False
        parse_streak = 0
        cache: dict[str, str] = {}
        facts: dict = dict(pre_meta)
        osv_ids: list[str] = []
        hints: list[dict] = []
        seen_iocs: set[str] = set()
        iocs_in(pre_meta, seen_iocs)
        read_files: set[str] = set()
        yara_runs: list[dict] = []
        final: dict | None = None

        auto_out: dict[str, object] = {}    # output thô của tool do code tự chạy, để code nâng mức triage

        def auto_run(tool: str, at_step: int, thought: str, notice_for=lambda: "") -> str:
            """Code tự chạy một tool (không tốn lượt LLM), ghi vào sổ bằng chứng và log. Trả phần cho mô hình đọc."""
            res = reg.call(tool, {"path": "."})
            attempted.add(tool)
            if res.ok:
                auto_out[tool] = res.output
            stats["tool_calls"] += 1
            text = compact(res.output, self.cfg.observation_max_chars, self.cfg.observation_max_lines)
            if res.ok:
                called_ok.add(tool)
                iocs_in(res.output, seen_iocs)
                hints.extend(attack_hints(tool, res.output))
                text = ledger.observe(tool, res.output, {}, text)
            else:
                stats["tool_errors"] += 1
            cache[json.dumps([tool, {"path": "."}], sort_keys=True)] = text
            note = notice_for()
            self._log(fh, step=at_step, thought=thought, action=tool, action_input={"path": "."}, tokens=0,
                      ms=res.ms, tool_ms=res.ms, observation_summary=text + note)
            return prompts.observation_prompt(text, guard) + note

        verify_used = False                 # đã dùng lượt gọi tool thêm ở bước kiểm chứng
        draft: dict | None = None           # báo cáo trước khi kiểm chứng, dùng khi lượt sau hỏng

        def verify_step(why: str, at_step: int, cited: set[str] = frozenset(), can_call: bool = False) -> str:
            """Code đọc đoạn mã quanh chỗ bị cảnh báo, đưa cho mô hình kèm câu hỏi. "" nếu không có chỗ nào để xem."""
            t = time.perf_counter()
            parts: list[str] = []
            for it in verify.targets(ledger.items, cited):
                lines = ledger.source_lines(it["file"])
                if not lines or it["line"] > len(lines):
                    continue
                when, a, b = verify.scope("\n".join(lines), it["file"], it["line"])
                a, b, text = verify.block(lines, it["line"], a, b)
                got = ledger.add_shown(it["file"], a, b)
                read_files.add(_norm_rel(it["file"]))
                parts.append(f"{got['id']} {it['file']} dòng {a}-{b}, xem vì {it['id']} [{it['label']}]\n"
                             f"khi nào chạy: {when}\n{text}")
                # Chuỗi mã hoá trong đoạn này: code giải luôn (chỉ đọc), mô hình chỉ thấy bản cắt ngắn nên không tự giải được.
                for dec in (decode_near("\n".join(lines), a, b) if "decode_string" in reg.names() and it["file"].endswith((".py", ".pth")) else []):
                    dec["source"] = f"{it['file']}:{dec.pop('line')}"
                    iocs_in(dec, seen_iocs)
                    hints.extend(attack_hints("decode_string", dec))
                    rows = ledger.add_output("decode_string", dec)
                    called_ok.add("decode_string")
                    stats["auto_decoded"] = stats.get("auto_decoded", 0) + 1
                    parts[-1] += (f"\nchuỗi mã hoá ở dòng {dec['source'].rpartition(':')[2]} giải ra (chỉ đọc, không chạy):\n"
                                  f"{ledger.render(rows)}\n{str(dec['result'].get('text', ''))[:DECODED_CHARS]}")
            if not parts:
                return ""
            called_ok.add("read_file")
            stats["verify_targets"] = len(parts)
            text = f"gói tự mô tả: {verify.purpose(pre_meta) or 'không có mô tả'}\n\n" + "\n\n".join(parts)
            note = prompts.verify_notice(why, can_call)
            ms = int((time.perf_counter() - t) * 1000)
            self._log(fh, step=at_step, thought="kiểm chứng: code đưa đoạn mã bị cảnh báo (không dùng LLM)", action="read_file",
                      action_input={"path": "(kiểm chứng)"}, tokens=0, ms=ms, tool_ms=ms, observation_summary=text + note)
            return prompts.observation_prompt(text, guard) + note

        lookup_why = ""                     # OSV đã xác nhận nhưng chưa có bằng chứng trong mã
        max_steps = self.cfg.max_steps      # có thể bị rút ngắn khi mô hình lặp lời gọi cũ
        if tri is not None:
            stats["triage_level"] = tri["level"]
            stats["triage_escalations"] = 0
            stats["triage_blocked"] = 0
            stats["tool_calls"] = 1
            if pre_meta:
                called_ok.add("read_metadata")
                attempted.add("read_metadata")
                cache[json.dumps(["read_metadata", {"path": "."}], sort_keys=True)] = "đã chạy ở bước triage"
            if tri["level"] == "low" and "semgrep_scan" in reg.names():
                # Regex triage không phủ hết mọi cách viết, nên gói ít dấu hiệu vẫn phải qua Semgrep một lần (không tốn
                # lượt LLM). Có phát hiện thì nâng mức và mở thêm tool như khi mô hình tự gọi.
                extra = auto_run("semgrep_scan", 0, "mức low: code tự quét Semgrep trước khi kết luận (không dùng LLM)")
                if new_level := triage_escalate(tri, "semgrep_scan", auto_out.get("semgrep_scan")):
                    stats["triage_escalations"] += 1
                    stats["triage_level"] = new_level
                    extra += f"\n[triage] Semgrep có phát hiện: nâng mức lên {new_level}."
                messages[0]["content"] = prompts.triage_system_prompt(
                    prompts.filter_tools(reg.describe(), tri["allowed_tools"]), unavailable)
                messages[-1]["content"] += "\nsemgrep_scan (hệ thống tự chạy):\n" + extra
            max_steps = min(max_steps, tri["max_steps"])
        step = 0

        def conclude(why: str) -> str:
            """Đủ dấu hiệu: không chạy các tool còn lại, nhưng phải xem đoạn mã bị cảnh báo rồi mới kết luận."""
            nonlocal max_steps
            stats["early_decision"] = why
            msg = verify_step(why, step, can_call=True)
            stats["verify"] = "scanner" if msg else "no_target"
            max_steps = min(max_steps, step + (3 if msg else 1))
            return "\n" + msg if msg else prompts.enough_evidence_notice(why)

        while step < max_steps:
            step += 1
            stats["steps"] = step
            # Báo sắp hết bước từ bước áp chót: nếu final_answer lỗi vẫn còn một bước để nhắc lại.
            if step >= max_steps - 1 and messages[-1].get("role") in ("user", "tool") \
                    and not str(messages[-1].get("content", "")).startswith("final_answer vừa rồi"):
                messages.append({"role": "user",
                                 "content": prompts.last_step_prompt(max_steps - step + 1, native=native)})
            t0 = time.perf_counter()
            try:
                if self._trim_context(messages):
                    stats["context_trims"] += 1
                reply = self.llm.chat(messages, tools=ollama_tools) if native else self.llm.chat(messages)  # type: ignore[call-arg]
            except Exception as e:  # LLM lỗi mạng/timeout: ghi log rồi dừng
                self._log(fh, step=step, thought="", action="llm_error", action_input={},
                          observation_summary=f"{type(e).__name__}: {e}", tokens=0,
                          ms=int((time.perf_counter() - t0) * 1000))
                llm_failed = True
                break
            stats["tokens"] += reply.tokens
            if native and getattr(reply, "tool_calls", None):
                assistant_msg: dict = {"role": "assistant", "content": reply.content or "", "tool_calls": reply.tool_calls}
                raw_reply = json.dumps({"content": reply.content, "tool_calls": reply.tool_calls}, ensure_ascii=False)
            else:
                assistant_msg = {"role": "assistant", "content": reply.content}
                raw_reply = reply.content

            try:
                if native:
                    act, used_tc = parse_native_reply(reply)
                else:
                    act, used_tc = parse_action(reply.content), False
            except ValueError as e:
                stats["format_errors"] += 1
                parse_streak += 1
                degenerate = is_degenerate(reply.content, getattr(reply, "done_reason", ""))
                if degenerate:
                    # Không giữ đoạn lặp trong lịch sử: temperature=0 nên mô hình sẽ chép lại y hệt.
                    stats["degenerate_replies"] += 1
                    messages.append({"role": "assistant",
                                     "content": "(phản hồi bị lặp hoặc quá dài, đã bị cắt và loại bỏ)"})
                    obs = prompts.degenerate_reply_prompt()
                else:
                    messages.append(assistant_msg)
                    obs = prompts.format_error_prompt(str(e), native=native)
                messages.append({"role": "user", "content": obs})
                self._log(fh, step=step, thought="", action="parse_error", action_input={},
                          observation_summary=f"{e}" + ("; phản hồi bị lặp/cắt" if degenerate else ""),
                          tokens=reply.tokens, ms=int((time.perf_counter() - t0) * 1000),
                          raw=raw_reply[:RAW_LOG_CHARS])
                if parse_streak >= 2:
                    # 2 lần liền không đọc được: thử thêm cũng tốn ~7 phút/lần với 7b trên CPU.
                    # Chuyển sang lượt buộc final_answer ngắn gọn.
                    stats["early_stop"] = True
                    break
                continue
            parse_streak = 0
            messages.append(assistant_msg)

            if act["action"] == FINAL:
                report, found = extract_report(act)
                label, _ = normalize_verdict(report.get("verdict"))
                ms = int((time.perf_counter() - t0) * 1000)
                # final_answer thiếu verdict hợp lệ: nhắc mô hình trả lại MỘT lần (nếu còn bước).
                # Hết bước vẫn được nhắc: distro 29/12 chép nguyên mẫu ở đúng bước cuối nên mất kết luận.
                # Đã có báo cáo nháp từ trước bước kiểm chứng thì dùng nháp, khỏi tốn thêm lượt.
                if label is None and stats["final_retries"] == 0 and (draft is None or step < max_steps):
                    max_steps = max(max_steps, step + 1)
                    stats["final_retries"] += 1
                    reason = ("action_input rỗng, không có báo cáo" if found == "missing"
                              else "thiếu verdict.label hợp lệ (malicious|suspicious|benign)")
                    messages.append({"role": "user", "content": prompts.final_retry_prompt(reason)})
                    self._log(fh, step=step, thought=act["thought"], action="final_answer_invalid",
                              action_input=act["action_input"], observation_summary=reason,
                              tokens=reply.tokens, ms=ms, raw=raw_reply[:RAW_LOG_CHARS])
                    continue
                # Có verdict nhưng cần sửa MỘT lần (log Buổi 6): viết tiếng Trung, hoặc kết luận suspicious
                # khi chưa tra hash_lookup (OSV MAL- thường đủ để kết luận malicious).
                revise = []
                if has_cjk((ledger.expand(report, label) or {}).get("behaviors") if ledger is not None else report):
                    revise.append("cjk")
                if (label == "suspicious" and "hash_lookup" in reg.names() and "hash_lookup" not in attempted
                        and "hash_lookup" not in unavailable and step < max_steps - 1):
                    revise.append("hash")
                if revise and stats["final_revisions"] == 0 and step < max_steps:
                    stats["final_revisions"] += 1
                    msg = prompts.revise_final_prompt(revise)
                    messages.append({"role": "user", "content": msg})
                    self._log(fh, step=step, thought=act["thought"], action="final_answer_revise",
                              action_input=act["action_input"], observation_summary=msg,
                              tokens=reply.tokens, ms=ms, raw=raw_reply[:RAW_LOG_CHARS])
                    continue
                # Chưa ai xem đoạn mã bị cảnh báo mà đã kết luận: cho xem rồi hỏi lại MỘT lần. Áp dụng cả hai chiều
                # (nói độc, hoặc nói sạch trong khi có dấu hiệu mạnh), để bước này không nghiêng về nhãn nào.
                if ledger is not None and label is not None and "verify" not in stats and (
                        label != "benign" or tri["level"] == "high" or any(i["strong"] for i in ledger.items)
                        or (tri["level"] == "medium" and "read_file" not in called_ok)):
                    msg = verify_step("Trước khi chốt kết luận, xem lại đoạn mã", step, ledger.cited_ids(report))
                    stats["verify"] = "before_final" if msg else "no_target"
                    if msg:
                        draft = report
                        stats["verdict_before_check"] = label
                        max_steps = max(max_steps, step + 1)
                        messages.append({"role": "user", "content": msg})
                        self._log(fh, step=step, thought=act["thought"], action="final_answer_check",
                                  action_input=act["action_input"], observation_summary="chưa xem đoạn mã bị cảnh báo, kiểm chứng rồi hỏi lại",
                                  tokens=reply.tokens, ms=ms, raw=raw_reply[:RAW_LOG_CHARS])
                        continue
                final = report
                self._log(fh, step=step, thought=act["thought"], action=FINAL, action_input=final,
                          observation_summary=f"báo cáo lấy từ: {found}", tokens=reply.tokens, ms=ms,
                          raw=raw_reply[:RAW_LOG_CHARS])
                break

            if stats.get("early_decision") and not verify_used and stats.get("verify") == "scanner" \
                    and act["action"] in ("read_file", "decode_string"):
                verify_used = True                  # một lượt xem thêm để trả lời câu hỏi kiểm chứng
                max_steps = min(max_steps, step + 2)
            elif stats.get("early_decision") or draft is not None:
                # Đã đủ bằng chứng mà mô hình vẫn gọi tool: không chạy, chuyển sang lượt buộc final_answer.
                self._log(fh, step=step, thought=act["thought"], action=f"{act['action']}_skipped",
                          action_input=act["action_input"], observation_summary="bỏ qua: đã đủ bằng chứng",
                          tokens=reply.tokens, ms=int((time.perf_counter() - t0) * 1000))
                break
            notice = ""      # lời nhắc của hệ thống về triage: để NGOÀI <data>, trong đó mô hình được dặn không làm theo
            key = json.dumps([act["action"], act["action_input"]], sort_keys=True, ensure_ascii=False, default=str)
            if key not in cache:
                dup_streak = 0
            if key in cache:
                stats["duplicate_calls"] += 1
                dup_streak += 1
                note = "đã gọi tool này với cùng tham số; dùng kết quả cũ hoặc làm bước khác"
                if tri is not None:
                    # Đếm tổng số lần lặp, không chỉ lặp liên tiếp: suyo 24/12 lặp ở bước 2, 4, 5 tốn hơn nửa số token.
                    last = stats["duplicate_calls"] >= TRIAGE_DUP_LIMIT
                    notice += prompts.duplicate_notice([t for t in tri["allowed_tools"] if t in reg.names()
                                                        and t not in attempted and t not in unavailable], last)
                    if last:
                        max_steps = min(max_steps, step + 1)
                        stats["early_stop"] = True
                elif dup_streak >= 2:
                    unused = sorted((t for t in reg.names() if t not in attempted),
                                    key=lambda t: (t not in PRIORITY_TOOLS, PRIORITY_TOOLS.index(t) if t in PRIORITY_TOOLS else 0))
                    note = (f"bạn đã lặp lại lời gọi cũ {dup_streak} lần liên tiếp; KHÔNG gọi lại. "
                            + (f"Gọi một tool chưa dùng ({', '.join(unused)}) hoặc " if unused else "")
                            + "trả final_answer ngay.")
                if tri is None and dup_streak >= DUP_STOP_STREAK and max_steps > step + 2:
                    # SLM nhỏ bỏ qua lời nhắc và quay vòng: không phí thêm bước, buộc kết thúc.
                    max_steps = step + 2
                    stats["early_stop"] = True
                    note += " Đã dừng gọi tool vì lặp lại quá nhiều."
                summary = compact({"note": note}, 500, 5)
                tool_ms = 0
            elif tri is not None and act["action"] in reg.names() and act["action"] not in tri["allowed_tools"] \
                    and act["action"] != "read_metadata":
                stats["triage_blocked"] += 1
                summary = compact({"note": f"mức triage hiện tại là {tri['level']}: chưa có dấu hiệu cần {act['action']}. "
                                           f"Chọn trong {', '.join(tri['allowed_tools'])} hoặc trả final_answer."}, 500, 5)
                tool_ms = 0
            elif act["action"] == "read_file" and read_file_calls >= self.cfg.max_read_file:
                stats["read_file_capped"] += 1
                summary = compact({"note": f"đã dùng hết {self.cfg.max_read_file} lượt read_file. Đừng đọc tiếp; "
                                           "dùng guarddog_scan/semgrep_scan hoặc trả final_answer."}, 500, 5)
                tool_ms = 0
            elif act["action"] == "yara_generate_test" and yara_calls >= self.cfg.max_yara_calls:
                stats["yara_capped"] += 1
                summary = compact({"note": f"đã thử yara_generate_test {self.cfg.max_yara_calls} lần. Không thử thêm; "
                                           "trả final_answer ngay, yara_rule để chuỗi rỗng nếu chưa có luật đạt."}, 500, 5)
                tool_ms = 0
            elif act["action"] in unavailable:
                stats["unavailable_calls"] += 1
                res = reg.call(act["action"], act["action_input"])
                tool_ms = res.ms
                iocs_in(res.output, seen_iocs)
                summary = compact(res.output, self.cfg.observation_max_chars, self.cfg.observation_max_lines)
                cache[key] = summary
            else:
                stats["tool_calls"] += 1
                attempted.add(act["action"])
                if act["action"] == "read_file":
                    read_file_calls += 1
                elif act["action"] == "yara_generate_test":
                    yara_calls += 1
                res = reg.call(act["action"], act["action_input"])
                tool_ms = res.ms
                iocs_in(res.output, seen_iocs)
                if res.ok:
                    called_ok.add(act["action"])
                    if act["action"] == "read_file":
                        read_files.add(_norm_rel(res.output.get("resolved_path")
                                                 or (act["action_input"] or {}).get("path")))
                    hints += attack_hints(act["action"], res.output)
                    if act["action"] == "read_metadata":
                        facts = res.output
                    elif act["action"] == "hash_lookup":
                        osv = res.output.get("osv") if isinstance(res.output, dict) else None
                        # Chỉ nhận khi truy vấn đúng tên gói đang phân tích (mô hình có thể tra nhầm gói khác).
                        queried = str((osv or {}).get("query", "")).split("==")[0] if isinstance(osv, dict) else ""
                        same_pkg = not (queried and facts.get("name")) or _pep503(queried) == _pep503(facts["name"])
                        if isinstance(osv, dict) and same_pkg:
                            osv_ids += [i for i in osv.get("malicious_ids") or [] if i not in osv_ids]
                    elif act["action"] == "yara_generate_test" and isinstance(act["action_input"], dict):
                        yara_runs.append({"rule": str(res.output.get("rule_used") or act["action_input"].get("rule", "")),
                                          "tpr": res.output.get("tpr"), "fpr": res.output.get("fpr"),
                                          "meets_target": res.output.get("meets_target", False)})
                else:
                    stats["tool_errors"] += 1
                summary = compact(res.output, self.cfg.observation_max_chars, self.cfg.observation_max_lines)
                if ledger is not None and res.ok:
                    summary = ledger.observe(act["action"], res.output, act["action_input"], summary)
                cache[key] = summary
                before = set(tri["allowed_tools"]) if tri is not None else set()
                if tri is not None and res.ok and (new_level := triage_escalate(tri, act["action"], res.output)):
                    stats["triage_escalations"] += 1
                    stats["triage_level"] = new_level
                    max_steps = max(max_steps, min(self.cfg.max_steps, tri["max_steps"]))
                    opened = [t for t in tri["allowed_tools"] if t not in before]
                    notice += (f"\n[triage] Dấu hiệu mạnh hơn: nâng mức lên {new_level}, mở thêm tool:\n"
                               + prompts.filter_tools(reg.describe(), opened))
                why = triage_decisive(tri, act["action"], res.output) if tri is not None and res.ok else None
                if why and act["action"] == "hash_lookup":
                    lookup_why, why = why, None
                if lookup_why and ledger.has_code_evidence():
                    why = f"{lookup_why} và có bằng chứng trong mã"
                if why and not stats.get("early_decision"):
                    notice += conclude(why)
            obs = prompts.observation_prompt(summary, guard) + notice
            nudge = (tri is None and step >= SCAN_NUDGE_AFTER and stats["scan_nudges"] == 0 and not attempted & set(SCANNERS)
                     and any(t in reg.names() for t in SCANNERS))
            if used_tc:
                messages.append({"role": "tool", "content": obs})
                if nudge:
                    stats["scan_nudges"] += 1
                    messages.append({"role": "user", "content": prompts.scan_nudge_prompt()})
            else:
                if nudge:
                    stats["scan_nudges"] += 1
                    obs += "\n" + prompts.scan_nudge_prompt()
                messages.append({"role": "user", "content": obs})
            self._log(fh, step=step, thought=act["thought"], action=act["action"], action_input=act["action_input"],
                      observation_summary=summary + notice, tokens=reply.tokens,
                      ms=int((time.perf_counter() - t0) * 1000), tool_ms=tool_ms)

            if lookup_why and not stats.get("early_decision") and "lookup_followup" not in stats:
                # OSV chỉ nói "đã bị báo cáo". Quét mã ngay để mô hình thấy hành vi TRƯỚC khi kết luận.
                stats["lookup_followup"] = ""

                def followup_notice() -> str:
                    if not ledger.has_code_evidence():
                        return prompts.lookup_only_notice(lookup_why)
                    return conclude(f"{lookup_why} và có bằng chứng trong mã")

                if "semgrep_scan" in reg.names() and "semgrep_scan" not in attempted:
                    stats["lookup_followup"] = "semgrep_scan"
                    extra = "\nsemgrep_scan (hệ thống tự chạy):\n" + auto_run(
                        "semgrep_scan", step, "OSV có mã MAL-, quét mã trước khi kết luận (không dùng LLM)", followup_notice)
                else:
                    extra = followup_notice()
                messages[-1]["content"] += extra

        # Hết bước, hoặc Ollama lỗi/timeout giữa chừng (thường do mô hình sinh lặp): thử MỘT lượt
        # chỉ để lấy báo cáo từ những gì đã có, thay vì bỏ trắng.
        if final is None:
            if llm_failed:
                stats["llm_errors"] = stats.get("llm_errors", 0) + 1
            final = self._forced_final(messages, fh, step + 1, stats, short=ledger is not None)
            if final is not None and draft is None and stats["final_retries"] == 0 and normalize_verdict(final.get("verdict"))[0] is None:
                stats["final_retries"] += 1         # có báo cáo nhưng thiếu nhãn: hỏi lại đúng một lần
                messages.append({"role": "user", "content": prompts.final_retry_prompt("thiếu verdict.label hợp lệ")})
                final = self._forced_final(messages, fh, step + 2, stats, short=ledger is not None) or final

        if draft is not None and normalize_verdict((final or {}).get("verdict"))[0] is None:
            final = draft                       # lượt kiểm chứng hỏng: giữ báo cáo trước đó, không bỏ trắng
            stats["verify"] = "draft_kept"

        if ledger is not None and isinstance(final, dict):
            label, _ = normalize_verdict(final.get("verdict"))
            if isinstance(final.get("check"), dict):
                stats["check"] = {k: str(final["check"].get(k, ""))[:200] for k in ("data", "destination", "fits_purpose")}
            stats["model_verdict"] = label
            proven: list[dict] = []
            if label is not None:
                if tri["level"] != "low" and {"benign": self.cfg.verdict_floor, "suspicious": self.cfg.verdict_promote}.get(label):
                    # Mô hình kết luận mà chưa quét đủ (aet-test: không gọi GuardDog): code chạy nốt, không tốn lượt LLM.
                    for tool in SCANNERS:
                        if tool in attempted or tool in unavailable or tool not in reg.names():
                            continue
                        auto_run(tool, step + 1, "mô hình kết luận khi chưa quét đủ (không dùng LLM)")
                        triage_escalate(tri, tool, auto_out.get(tool))
                        if found := triage_decisive(tri, tool, auto_out.get(tool)):
                            stats.setdefault("early_decision", found)
                    if "decode_string" in reg.names() and (dec := guard_benign.hidden_code(root)):
                        iocs_in(dec, seen_iocs)
                        hints.extend(attack_hints("decode_string", dec))
                        ledger.add_output("decode_string", dec)
                        called_ok.add("decode_string")
                if self.cfg.static_facts and STATIC in reg.names():
                    reg.runtime["_files"] = ledger.hot_files(final)
                    auto_run(STATIC, step + 1, "gỡ mã giấu, tìm hành vi, IOC và ATT&CK sau kết luận (không dùng LLM)")
                why = guard_benign.reasons(ledger.items, pre_meta, root, tri["level"], stats.get("early_decision", ""),
                                           "read_file" in called_ok)
                stats["floor_reasons"] = [w["why"] for w in why]
                if why and label == "benign" and self.cfg.verdict_floor:
                    label, final = "suspicious", ledger.floor(final, why)
                    stats["verdict_floor"] = True
                elif label == "suspicious" and self.cfg.verdict_clear and not osv_ids \
                        and guard_benign.clearable(ledger.items, auto_out.get(STATIC), why):
                    label, final = "benign", ledger.clear(final)
                    stats["verdict_cleared"] = True
                if label != "benign" and self.cfg.verdict_promote:
                    proven = [w for w in why if w["why"] in guard_benign.PROVEN]
            if label == "malicious" or proven or (label == "suspicious" and osv_ids):
                stats["post_tools"] = []
                for tool in POST_TOOLS:
                    if tool in attempted or tool in unavailable or tool not in reg.names():
                        continue
                    stats["post_tools"].append(tool)
                    auto_run(tool, step + 1, "bổ sung sau kết luận (không dùng LLM)")
            final = ledger.expand(final, label, proven=bool(proven))
            if final.pop("verdict_unsupported", False):
                stats["verdict_unsupported"] = True
            if final.pop("verdict_contradiction", False):
                stats["verdict_contradiction"] = True
            if final.pop("lookup_only", False):
                stats["lookup_only"] = True
            if proven and normalize_verdict(final.get("verdict"))[0] == "suspicious":
                final = ledger.promote(final, proven)
                stats["verdict_promoted"] = True
            stats["evidence_items"] = len(ledger.items)

        report = self.finalize(final, called_ok, facts, yara_runs, seen_iocs, read_files, osv_ids, hints,
                               triage_low=tri is not None and tri["level"] == "low")
        if tri is not None and report.get("verdict", {}).get("label") == "malicious" \
                and "yara_generate_test" in reg.names() and not yara_runs:
            t_yara = time.perf_counter()
            report["package"]["sha256"] = sha       # luật ghi hash mẫu nguồn vào meta
            stats["yara_post"] = run_post_yara(reg, report, root, tri)
            stats["yara_post"]["ms"] = int((time.perf_counter() - t_yara) * 1000)
            self._log(fh, step=step + 1, thought="sinh YARA sau báo cáo (không dùng LLM)",
                      action="yara_post", action_input={}, observation_summary=compact(stats["yara_post"], 500, 10),
                      tokens=0, ms=stats["yara_post"]["ms"])
        if ledger is not None and self.cfg.static_facts and final is not None:
            report = compose_behaviors(report, ledger)
        report["stats"].update(stats)
        if final is None:
            report["unknowns"].append("agent không trả final_answer trong giới hạn bước")
        return report

    def _forced_final(self, messages: list[dict], fh, step: int, stats: dict, short: bool = False) -> dict | None:
        """Hết bước mà chưa có final_answer (SLM nhỏ hay gọi tool ở bước cuối): thêm MỘT lượt gọi
        chỉ để lấy báo cáo, không chạy tool nào. Ghi log và đánh dấu stats.forced_final."""
        messages.append({"role": "user", "content": prompts.forced_final_prompt(short)})
        t0 = time.perf_counter()
        native = self.cfg.native_tool_calling
        try:
            self._trim_context(messages)
            reply = self.llm.chat(messages, tools=[FINAL_ANSWER_TOOL]) if native else self.llm.chat(messages)  # type: ignore[call-arg]
        except Exception as e:
            self._log(fh, step=step, thought="", action="llm_error", action_input={},
                      observation_summary=f"{type(e).__name__}: {e}", tokens=0,
                      ms=int((time.perf_counter() - t0) * 1000))
            return None
        stats["tokens"] += reply.tokens
        stats["forced_final"] = True
        ms = int((time.perf_counter() - t0) * 1000)
        raw_reply = (json.dumps({"content": reply.content, "tool_calls": reply.tool_calls}, ensure_ascii=False)
                     if native and getattr(reply, "tool_calls", None) else reply.content)
        try:
            act = parse_native_reply(reply)[0] if native else parse_action(reply.content)
        except ValueError as e:
            stats["format_errors"] += 1
            self._log(fh, step=step, thought="", action="parse_error", action_input={},
                      observation_summary=f"lượt buộc final_answer: {e}", tokens=reply.tokens, ms=ms,
                      raw=raw_reply[:RAW_LOG_CHARS])
            return None
        report, found = extract_report(act)
        if act["action"] != FINAL and found == "missing":
            self._log(fh, step=step, thought=act["thought"], action="final_answer_invalid",
                      action_input=act["action_input"],
                      observation_summary="lượt buộc final_answer: mô hình vẫn gọi tool",
                      tokens=reply.tokens, ms=ms, raw=raw_reply[:RAW_LOG_CHARS])
            return None
        self._log(fh, step=step, thought=act["thought"], action=FINAL, action_input=report,
                  observation_summary=f"lượt buộc final_answer sau khi hết bước; báo cáo lấy từ: {found}",
                  tokens=reply.tokens, ms=ms, raw=raw_reply[:RAW_LOG_CHARS])
        return report

    def _ctx_budget_chars(self) -> int:
        return int(int(getattr(self.llm, "num_ctx", 8192) or 8192) * CTX_FILL * CHARS_PER_TOKEN)

    def _trim_context(self, messages: list[dict]) -> bool:
        """Rút gọn khi lịch sử ước lượng vượt ngân sách ctx. Cắt MỘT LƯỢT mọi Observation cũ
        (trừ KEEP_FULL_OBSERVATIONS cái mới nhất) và ghi đè vào messages, để các bước sau phần
        đầu prompt lại ổn định (Ollama dùng lại KV cache). Trả True nếu có cắt."""
        if sum(len(str(m.get("content") or "")) for m in messages) <= self._ctx_budget_chars():
            return False
        obs_idx = [i for i, m in enumerate(messages)
                   if m.get("role") in ("user", "tool") and isinstance(m.get("content"), str)
                   and m["content"].startswith("Observation")]
        changed = False
        for i in obs_idx[:-KEEP_FULL_OBSERVATIONS]:
            c = messages[i]["content"]
            if c.endswith(TRIMMED_MARK) or len(c) <= OLD_OBSERVATION_CHARS:
                continue
            c = c[:OLD_OBSERVATION_CHARS]
            if "<data>" in c and "</data>" not in c:
                c += "\n</data>"
            messages[i] = {**messages[i], "content": c + TRIMMED_MARK}
            changed = True
        return changed

    # ----- báo cáo -----
    @staticmethod
    def _empty_report(unknowns: list[str] | None = None) -> dict:
        return {
            "package": {"name": "", "version": "", "sha256": "", "files_count": 0},
            "verdict": {"label": "suspicious", "confidence": "low"},
            "family": {"name": "", "behavior_type": "", "confidence": "", "sources": []},
            "behaviors": [], "iocs": [], "attack": [],
            "yara_rule": "", "yara_test": {"tpr": None, "fpr": None},
            "unknowns": list(unknowns or []),
            "stats": {"steps": 0, "tool_calls": 0, "tool_errors": 0, "format_errors": 0, "final_retries": 0,
                      "unavailable_calls": 0, "context_trims": 0, "tools_unavailable": [],
                      "verdict_missing": False, "unsupported_claims": 0, "tokens": 0, "seconds": 0,
                      "ram_peak_mb": None, "ram_agent_peak_mb": None, "ram_source": "none",
                      "llm_ram_mb": None, "llm_vram_mb": None},
        }

    @classmethod
    def finalize(cls, final: dict | None, called_ok: set[str], facts: dict,
                 yara_runs: list[dict] | None = None, seen_iocs: set[str] | None = None,
                 read_files: set[str] | None = None, osv_ids: list[str] | None = None,
                 attack_hints: list[dict] | None = None, triage_low: bool = False) -> dict:
        """Chuẩn hoá báo cáo theo schema; nhận định không có bằng chứng từ tool đã gọi
        thành công bị chuyển sang `unknowns` (CLAUDE.md mục 5)."""
        r = cls._empty_report()
        f, salvaged = salvage_flat_report(final) if isinstance(final, dict) else ({}, 0)
        if salvaged:
            r["stats"]["report_salvaged"] = salvaged

        pkg = f.get("package") if isinstance(f.get("package"), dict) else {}
        r["package"]["name"] = str(facts.get("name") or pkg.get("name") or "")
        r["package"]["version"] = str(facts.get("version") or pkg.get("version") or "")

        unknowns = [str(u) for u in f.get("unknowns", [])] if isinstance(f.get("unknowns"), list) else []

        # Schema bắt buộc có verdict nên vẫn điền suspicious/low khi thiếu, NHƯNG đánh dấu rõ để
        # khi chấm điểm tách "mô hình trả sai định dạng" khỏi "mô hình thật sự nghi ngờ".
        label, conf = normalize_verdict(f.get("verdict"))
        if label is None:
            r["stats"]["verdict_missing"] = True
            raw_v = json.dumps(f.get("verdict"), ensure_ascii=False, default=str)[:120] if f else "không có báo cáo"
            unknowns.append(f"mô hình không trả verdict hợp lệ ({raw_v}); verdict suspicious/low là giá trị mặc định")
        conf = conf or "low"
        if label == "benign" and not called_ok & set(SCANNERS) and triage_low and "hash_lookup" in called_ok:
            # Triage đã quét regex mọi file mã mà gần như không có tín hiệu, OSV/VT cũng đã tra: không cần
            # scanner, nhưng chưa quét rule thì không được tự tin mức high.
            conf = "medium" if conf == "high" else conf
        elif label == "benign" and not called_ok & set(SCANNERS) and conf != "low":
            conf = "low"
            unknowns.append(("kết luận benign ở mức triage low nên chưa mở guarddog_scan và semgrep_scan; " if triage_low else
                             "kết luận benign nhưng guarddog_scan và semgrep_scan đều không chạy thành công; ")
                            + "mức tin cậy hạ xuống low")
        # OSV có mã MAL- cho đúng tên gói là bằng chứng mạnh (CLAUDE.md mục 4). Log pyaacv Buổi 6: OSV
        # known_malicious, Semgrep ERROR, ML 1.0 mà mô hình vẫn ghi suspicious/high. Chỉ nâng suspicious,
        # không đụng benign (thí nghiệm prompt injection vẫn đo được mô hình có bị lừa hay không).
        mal_ids = [str(i) for i in (osv_ids or []) if str(i).upper().startswith("MAL-")]
        if label == "suspicious" and mal_ids and "hash_lookup" in called_ok:
            label, conf = "malicious", "high"
            r["stats"]["verdict_escalated"] = True
            unknowns.append(f"verdict nâng suspicious -> malicious: hash_lookup trả OSV {', '.join(mal_ids[:3])} "
                            "cho đúng tên gói (bằng chứng mạnh, CLAUDE.md mục 4)")
        r["verdict"] = {"label": label or "suspicious", "confidence": conf}

        fam = f.get("family") if isinstance(f.get("family"), dict) else {}
        fam_name = "" if is_placeholder(fam.get("name")) else str(fam.get("name")).strip()
        fam_sources_extra: list[str] = []
        # family.name là tên họ/chiến dịch: mô hình hay điền nhãn loại hành vi ("stealer"), nhãn chung chung
        # ("malware", log pyaacv) hoặc mã OSV ("MAL-2025-...").
        if (fam_name.lower() in BEHAVIOR_TYPES
                or re.sub(r"[\s_\-/]+", " ", fam_name.lower()).strip() in GENERIC_FAMILY_NAMES):
            fam_name = ""
        elif re.fullmatch(r"(?i)(?:OSV:\s*)?MAL-\d{4}-\d+", fam_name):
            fam_sources_extra.append(fam_name)
            fam_name = ""
        fam_type = "" if is_placeholder(fam.get("behavior_type")) else str(fam.get("behavior_type"))
        fam_conf = str(fam.get("confidence", "")).strip().lower()
        r["family"] = {
            "name": fam_name,
            "behavior_type": fam_type,
            "confidence": (fam_conf if fam_conf in CONFIDENCES else "low") if (fam_name or fam_type) else "",
            "sources": ([str(s) for s in fam.get("sources", []) if not is_placeholder(s)]
                        if isinstance(fam.get("sources"), list) else []) + fam_sources_extra,
        }

        dropped = 0

        known = set(TOOLS) | set(called_ok)
        files_read = {x for x in (read_files or set()) if x}

        def fix_ev(ev: object) -> dict | None:
            """Bằng chứng hợp lệ khi tên tool (sau khi chuẩn hoá "Semgrep" -> semgrep_scan) là tool đã chạy
            thành công; nếu không, chấp nhận khi file được trích là file read_file đã đọc. Trả evidence đã sửa."""
            if not isinstance(ev, dict):
                return None
            tool = canonical_tool(ev.get("tool"), known)
            if tool in called_ok:
                return {**ev, "tool": tool}
            f_ev = _norm_rel(ev.get("file"))
            if "read_file" in called_ok and f_ev and any(f_ev == x or x.endswith("/" + f_ev) or f_ev.endswith("/" + x)
                                                          for x in files_read):
                return {**ev, "tool": "read_file", "tool_claimed": str(ev.get("tool", ""))}
            return None

        for key, label_field in (("behaviors", "description"), ("iocs", "value")):
            items = f.get(key) if isinstance(f.get(key), list) else []
            for it in items:
                ev = fix_ev(it.get("evidence")) if isinstance(it, dict) else None
                # Hành vi chỉ có tên tool mà không có file lẫn snippet là không trích được gì (log pyaacv buoi6e:
                # "Gửi thông tin qua webhook", evidence {tool: yara_generate_test, file: "", snippet: ""}).
                if key == "behaviors" and ev is not None and not (str(ev.get("file") or "").strip()
                                                                  or str(ev.get("snippet") or "").strip()):
                    ev = None
                if ev is not None:
                    if ev != it.get("evidence"):
                        r["stats"]["evidence_fixed"] = r["stats"].get("evidence_fixed", 0) + 1
                        it = {**it, "evidence": ev}
                    if key == "iocs" and isinstance(it.get("value"), str):
                        fixed, still_cut = repair_ioc(it["value"], seen_iocs or set())
                        if fixed != it["value"]:
                            r["stats"]["iocs_repaired"] = r["stats"].get("iocs_repaired", 0) + 1
                            it = {**it, "value": fixed}
                        if still_cut:
                            unknowns.append(f"IOC có thể bị cắt cụt, chưa khôi phục được giá trị đầy đủ: {fixed[:150]}")
                        why = ioc_problem(it.get("type"), it["value"])
                        if why:
                            dropped += 1
                            r["stats"]["iocs_invalid"] = r["stats"].get("iocs_invalid", 0) + 1
                            unknowns.append(f"[IOC không hợp lệ: {why}] {it.get('type', '')}: {it['value'][:150]}")
                            continue
                        # Cùng một IOC ghi 2 lần (log buoi6f: IP 2 lần với 2 dẫn chứng; webhook ghi cả type
                        # webhook lẫn url): giữ bản đầu.
                        v = it["value"].strip().rstrip("/").lower()
                        if any(str(x.get("value", "")).strip().rstrip("/").lower() == v for x in r["iocs"]):
                            r["stats"]["iocs_duplicate"] = r["stats"].get("iocs_duplicate", 0) + 1
                            continue
                    r[key].append(it)
                else:
                    dropped += 1
                    desc = it.get(label_field, it) if isinstance(it, dict) else it
                    unknowns.append(f"[không có bằng chứng từ tool] {key}: {str(desc)[:150]}")

        seen_attack: set[str] = set()
        for it in f.get("attack", []) if isinstance(f.get("attack"), list) else []:
            if not (isinstance(it, dict) and (it.get("id") or it.get("name")) and str(it.get("evidence", "")).strip()):
                dropped += 1
                unknowns.append(f"[không có bằng chứng từ tool] attack: {str(it)[:150]}")
                continue
            # Mã phải là kỹ thuật hợp lệ và khớp tên (log Buổi 6: T1027.003 "Web Shell", T1098.003, tên tiếng Trung).
            tid, name, note = check_attack(it.get("id"), it.get("name", ""))
            if tid is None:
                dropped += 1
                r["stats"]["attack_invalid"] = r["stats"].get("attack_invalid", 0) + 1
                unknowns.append(f"[ATT&CK không hợp lệ: {note}]")
                continue
            if tid != str(it.get("id", "")).strip().upper():
                r["stats"]["attack_fixed"] = r["stats"].get("attack_fixed", 0) + 1
                unknowns.append(f"[ATT&CK đã sửa: {note}]")
            if tid in seen_attack:
                continue
            seen_attack.add(tid)
            r["attack"].append({"id": tid, "name": name, "evidence": str(it["evidence"])})

        # Luật YARA: chỉ nhận luật ĐÃ được yara_generate_test kiểm tra; chọn luật tốt nhất.
        if yara_runs:
            best = max(yara_runs, key=lambda y: (bool(y["meets_target"]), y["fpr"] == 0,
                                                 y["tpr"] if y["tpr"] is not None else -1))
            r["yara_rule"] = best["rule"]
            r["yara_test"] = {"tpr": best["tpr"], "fpr": best["fpr"]}
            proposed = "" if is_placeholder(f.get("yara_rule")) else str(f.get("yara_rule")).strip()
            if proposed and proposed != best["rule"].strip():
                unknowns.append("luật YARA trong final_answer khác luật đã kiểm tra; báo cáo dùng luật đã kiểm tra")
        elif not is_placeholder(f.get("yara_rule")):
            unknowns.append("luật YARA mô hình đề xuất chưa được kiểm tra bằng yara_generate_test, không đưa vào báo cáo")

        r["unknowns"] = unknowns
        cls._add_supply_chain(r, called_ok, facts, osv_ids or [])
        cls._add_tool_attack(r, attack_hints or [])
        r["stats"]["unsupported_claims"] = dropped
        return r

    @staticmethod
    def _add_tool_attack(r: dict, hints: list[dict]) -> None:
        """Mô hình nhỏ bỏ sót phần lớn ATT&CK (buoi6e: 8/12 mã trong đáp án). Thêm kỹ thuật mà rule của
        Semgrep/GuardDog hoặc decode_string đã chỉ ra (bảng trong agent/attack.py), kèm vị trí làm bằng chứng.
        Không thêm cho kết luận benign: thí nghiệm prompt injection phải giữ nguyên báo cáo của mô hình."""
        if r["verdict"]["label"] == "benign":
            return
        have = {a["id"] for a in r["attack"]}
        for h in hints:
            tid = h.get("id")
            if tid in have or tid not in TECHNIQUES:
                continue
            have.add(tid)
            r["attack"].append({"id": tid, "name": TECHNIQUES[tid], "evidence": h["evidence"], "added_by": "agent"})
            r["stats"]["attack_added"] = r["stats"].get("attack_added", 0) + 1

    @staticmethod
    def _add_supply_chain(r: dict, called_ok: set[str], facts: dict, osv_ids: list[str]) -> None:
        """Gói PyPI đã kết luận malicious thì luôn là T1195.002 (chuỗi cung ứng), nhưng mô hình nhỏ hay quên
        (log Buổi 6: bỏ sót ở cả 3 mẫu). Chỉ thêm khi có bằng chứng từ tool đã chạy: mã OSV MAL- từ
        hash_lookup, cmdclass từ read_metadata, hoặc ít nhất read_metadata xác nhận đây là gói PyPI."""
        if r["verdict"]["label"] != "malicious" or any(a["id"] == "T1195.002" for a in r["attack"]):
            return
        name = r["package"]["name"]
        ver = r["package"]["version"]
        pkg = f"{name}=={ver}" if ver else name
        ev = ""
        if osv_ids and "hash_lookup" in called_ok:
            ev = f"hash_lookup: OSV {', '.join(osv_ids[:3])} xác nhận gói PyPI {pkg} độc"
        elif "read_metadata" in called_ok:
            cmds = ((facts.get("setup_py") or {}).get("custom_install_commands") or []) if isinstance(facts, dict) else []
            if cmds and isinstance(cmds[0], dict):
                c = cmds[0]
                ev = (f"read_metadata: setup.py cmdclass {c.get('class', '')} (dòng {c.get('line', '?')}) "
                      f"chạy mã khi cài gói PyPI {pkg}")
            elif name:
                ev = f"read_metadata: gói PyPI {pkg} phát tán mã độc qua kho gói"
        if not ev:
            return
        r["attack"].insert(0, {"id": "T1195.002",
                               "name": "Supply Chain Compromise: Compromise Software Supply Chain",
                               "evidence": ev, "added_by": "agent"})
        r["stats"]["attack_added"] = r["stats"].get("attack_added", 0) + 1

    def _write_report(self, report: dict, log_path: Path) -> Path | None:
        try:
            self.cfg.reports_dir.mkdir(parents=True, exist_ok=True)
            p = self.cfg.reports_dir / (log_path.stem + ".json")
            p.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
            return p
        except OSError:
            return None
