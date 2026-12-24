"""Tool `yara_generate_test`: agent đề xuất luật YARA -> biên dịch -> chạy trên gói hiện tại,
bộ mẫu độc (lọc theo họ / loại hành vi nếu có) và bộ gói sạch -> trả TPR / FPR.

- Luật lỗi cú pháp: trả thông báo lỗi để agent tự sửa.
- `include` bị tắt khi biên dịch (luật không đọc được file khác trên máy).
- Mỗi mẫu được giải nén an toàn (tools.samples.open_sample) và quét từng file dạng byte;
  một gói "khớp" nếu có ít nhất một file khớp. Nội dung mẫu được cache trong RAM.
- Mục tiêu (CLAUDE.md mục 6): TPR ≥ 90% trên mẫu cùng họ, FPR = 0 trên bộ sạch;
  tên luật CMP198_PyPI_<họ>, có meta (description, author = "agent", date, hash mẫu nguồn).
- `dataset="tune"` (chỉ agent/yara_post.py dùng): quét bộ chỉnh luật data/train thay cho bộ chấm. Thiếu bộ này
  thì quét bộ chấm và ghi rõ `dataset: "eval"`.
- `tpr_other`: TPR không tính chính gói đang phân tích (luật dựng từ gói đó nên gần như chắc chắn khớp nó).
"""

from __future__ import annotations

import re
from pathlib import Path

from tools.common import iter_files
from tools.samples import family_of, iter_samples, load_ground_truth, open_sample

NAME = "yara_generate_test"
DESCRIPTION = (
    "Kiểm tra luật YARA bạn viết: biên dịch, chạy trên gói hiện tại, bộ mẫu độc và bộ gói sạch, "
    "trả TPR/FPR và danh sách mẫu bỏ sót / báo nhầm. Luật nên kết hợp IOC với mẫu mã đặc trưng "
    "(vd. cmdclass + os.environ + requests.post). Tên CMP198_PyPI_<họ>, có meta. Mục tiêu TPR≥0.9, FPR=0."
)
INPUT_SCHEMA = {"rule": "toàn văn luật YARA", "family": "họ hoặc loại hành vi để lọc bộ mẫu độc (tuỳ chọn)"}

PROJECT_ROOT = Path(__file__).resolve().parent.parent
MAX_RULE_CHARS = 20_000
MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_CACHE_BYTES = 300 * 1024 * 1024
SCAN_TIMEOUT_S = 10

try:
    import yara
except ImportError:  # pragma: no cover
    yara = None

# cache nội dung mẫu: path -> (mtime, [(relpath, bytes)])
_CACHE: dict[str, tuple[float, list[tuple[str, bytes]]]] = {}
_CACHE_BYTES = 0


def _load_files(root: Path) -> list[tuple[str, bytes]]:
    out = []
    for p in iter_files(root, None, MAX_FILE_BYTES):
        try:
            out.append((p.relative_to(root).as_posix(), p.read_bytes()))
        except OSError:
            continue
    return out


def sample_files(p: Path, password: bytes | None) -> list[tuple[str, bytes]]:
    global _CACHE_BYTES
    key = str(p.resolve())
    mtime = p.stat().st_mtime
    hit = _CACHE.get(key)
    if hit and hit[0] == mtime:
        return hit[1]
    with open_sample(p, password) as root:
        files = _load_files(root)
    size = sum(len(b) for _, b in files)
    if _CACHE_BYTES + size <= MAX_CACHE_BYTES:
        _CACHE[key] = (mtime, files)
        _CACHE_BYTES += size
    return files


def _string_hits(matches, limit: int = 5) -> list[dict]:
    out = []
    for m in matches:
        for s in getattr(m, "strings", []):
            if hasattr(s, "instances"):  # yara-python >= 4.3
                for inst in s.instances[:2]:
                    out.append({"rule": m.rule, "string": s.identifier, "offset": inst.offset,
                                "data": inst.matched_data[:60].decode("latin-1")})
            elif isinstance(s, tuple):  # bản cũ: (offset, identifier, data)
                out.append({"rule": m.rule, "string": s[1], "offset": s[0], "data": s[2][:60].decode("latin-1")})
            if len(out) >= limit:
                return out
    return out


def match_files(rules, files: list[tuple[str, bytes]]) -> tuple[bool, list[dict]]:
    for rel, data in files:
        try:
            ms = rules.match(data=data, timeout=SCAN_TIMEOUT_S)
        except Exception:
            continue
        if ms:
            return True, [dict(h, file=rel) for h in _string_hits(ms)]
    return False, []


def lint(rule: str) -> list[str]:
    warns = []
    names = re.findall(r"^\s*(?:private\s+|global\s+)*rule\s+([A-Za-z_]\w*)", rule, flags=re.M)
    if not names:
        warns.append("không thấy khai báo rule")
    for n in names:
        if not n.startswith("CMP198_PyPI_"):
            warns.append(f"tên luật '{n}' nên theo dạng CMP198_PyPI_<họ>")
    if "meta:" not in rule:
        warns.append("thiếu phần meta (description, author = \"agent\", date, hash)")
    else:
        for k in ("description", "author", "date", "hash"):
            if not re.search(rf"\b{k}\w*\s*=", rule):
                warns.append(f"meta thiếu '{k}'")
    strings = re.findall(r"\$\w*\s*=\s*\"([^\"]*)\"", rule)
    if strings and all(re.search(r"https?://|\d+\.\d+\.\d+\.\d+|webhooks", s) for s in strings):
        warns.append("luật chỉ dựa vào IOC (URL/IP/webhook); thêm mẫu mã đặc trưng để không hỏng khi tác giả đổi URL")
    return warns


RULE_TEMPLATE = (
    'rule CMP198_PyPI_<ho> {\n'
    '    meta:\n        description = "mo ta ngan, chi ky tu ASCII"\n        author = "agent"\n'
    '    strings:\n        $a = "requests.post"\n        $b = "discord.com/api/webhooks"\n'
    '    condition:\n        2 of them\n}'
)
MODIFIER_FIX = {"wide_string": "ascii wide", "ascii_string": "ascii", "nocase_string": "nocase",
                "fullword_string": "fullword", "string_wide": "ascii wide", "string_ascii": "ascii"}


def _ascii(text: str) -> str:
    import unicodedata
    text = text.replace("đ", "d").replace("Đ", "D").replace("“", '"').replace("”", '"').replace("’", "'")
    return unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode("ascii")


_QUOTED_RE = re.compile(r'"(?:[^"\\\n]|\\.)*"')


def _outside_quotes(r: str, fn) -> str:
    """Áp fn lên phần nằm NGOÀI chuỗi "..." của luật (không đụng nội dung chuỗi)."""
    out, last = [], 0
    for m in _QUOTED_RE.finditer(r):
        out += [fn(r[last:m.start()]), m.group(0)]
        last = m.end()
    return "".join(out + [fn(r[last:])])


def fix_wide_only(rule: str) -> tuple[str, bool]:
    """`wide` một mình chỉ khớp chuỗi UTF-16; mã Python trong gói là ASCII/UTF-8 nên luật không khớp cả
    chính mẫu (log aiogram Buổi 6: TPR 0). Thêm `ascii` cạnh `wide` khi thiếu."""
    def one(seg: str) -> str:
        return re.sub(r"(?<!\bascii )\bwide\b(?! ascii\b)", "ascii wide", seg)
    fixed = _outside_quotes(rule, one)
    return fixed, fixed != rule


_HEADER_RE = re.compile(r"^(\s*(?:(?:private|global)\s+)*rule\s+[A-Za-z_]\w*)\s*:\s*([^{]*?)\s*\{")
_STR_TAIL_RE = re.compile(r"[\s;]*(?:(?:ascii|wide|nocase|fullword|private|xor(?:\([^)]*\))?"
                          r"|base64(?:wide)?(?:\([^)]*\))?)[\s;]*)*$")


def fix_tags(rule: str) -> tuple[str, bool]:
    """Tag sau dấu ':' chỉ được là định danh (rule x : tag1 tag2 {). SLM hay viết cả câu mô tả
    (log suyo: 'rule suyo_stealer : Malicious code in suyo (PyPI) {'): bỏ cả phần tag."""
    m = _HEADER_RE.match(rule)
    if not m or re.fullmatch(r"(?:[A-Za-z_]\w*\s*)*", m.group(2)):
        return rule, False
    return m.group(1) + " {" + rule[m.end():], True


def fix_inner_quotes(rule: str) -> tuple[str, bool]:
    """Chuỗi chép nguyên mã Python có dấu " bên trong (log aiogram: $a = "connect(("147.45.124.42",5555))").
    Với mỗi khai báo $x = "...", lấy dấu " CUỐI CÙNG mà sau nó chỉ còn modifier làm dấu đóng, rồi escape các
    dấu " chưa escape ở giữa. Chỉ dùng khi luật đã lỗi biên dịch; kết quả được biên dịch lại để kiểm."""
    m = re.search(r"\bstrings\s*:", rule)
    c = re.search(r"\bcondition\s*:", rule[m.end():]) if m else None
    if not m or not c:
        return rule, False
    start, end = m.end(), m.end() + c.start()
    parts = re.split(r"(?=\$\w*\s*=)", rule[start:end])
    changed = False
    for i, d in enumerate(parts):
        h = re.match(r"(\$\w*\s*=\s*)\"", d)
        if not h:
            continue
        body = d[h.end():]
        closes = [j for j, ch in enumerate(body) if ch == '"' and _STR_TAIL_RE.fullmatch(body[j + 1:])]
        if not closes:
            continue
        inner, tail = body[:closes[-1]], body[closes[-1]:]
        esc = re.sub(r'(?<!\\)"', r'\\"', inner)
        if esc != inner:
            parts[i] = h.group(1) + '"' + esc + tail
            changed = True
    return (rule[:start] + "".join(parts) + rule[end:], True) if changed else (rule, False)


def repair_rule(rule: str) -> tuple[str, list[str]]:
    """Sửa các lỗi cú pháp SLM hay mắc mà không đổi ý nghĩa luật: bọc ```yara, thiếu từ khoá `rule`,
    modifier viết sai (wide_string), thiếu phần condition (thêm `any of them`), ký tự không phải ASCII."""
    fixes: list[str] = []
    r = rule.strip()
    if r.startswith("```"):
        r = re.sub(r"^```[a-zA-Z]*\s*|\s*```$", "", r).strip()
        fixes.append("bỏ khối ```")
    if not re.match(r"^\s*(?:(?:private|global)\s+)*rule\s", r) and not r.startswith("import") \
            and re.match(r"^\s*[A-Za-z_][\w\-.]*\s*(?::[^{]*)?\{", r):
        r = "rule " + r
        fixes.append("thêm từ khoá 'rule'")
    # Tên luật chỉ gồm chữ, số, '_' (log: 'rule cmp198_PyPI_MAL-2024-11742 {').
    m = re.match(r"^(\s*(?:(?:private|global)\s+)*rule\s+)([A-Za-z_][\w\-.]*)", r)
    if m and re.search(r"[-.]", m.group(2)):
        r = m.group(1) + re.sub(r"[-.]", "_", m.group(2)) + r[m.end():]
        fixes.append("đổi '-'/'.' trong tên luật thành '_'")
    r, tagged = fix_tags(r)
    if tagged:
        fixes.append("bỏ tag không hợp lệ sau dấu ':' (tag chỉ là định danh)")
    r, quoted = fix_inner_quotes(r)
    if quoted:
        fixes.append("escape dấu \" nằm giữa chuỗi")
    for bad, good in MODIFIER_FIX.items():
        if re.search(rf"\b{bad}\b", r):
            r = re.sub(rf"\b{bad}\b", good, r)
            fixes.append(f"modifier '{bad}' -> '{good}'")
    # Mô hình hay quên dấu '}' cuối luật (log suyo buoi6d lượt đầu).
    bare = _QUOTED_RE.sub("", r)
    if bare.count("{") == bare.count("}") + 1 and re.search(r"\bcondition\s*:", r):
        r = r.rstrip() + "\n}"
        fixes.append("thêm dấu '}' đóng luật")
    # Luật viết trên một dòng hay ngăn chuỗi bằng ';' (kiểu C): YARA không có dấu này.
    r2 = _outside_quotes(r, lambda seg: re.sub(r"\s*;\s*", " ", seg))
    if r2 != r:
        r = r2
        fixes.append("bỏ dấu ';' (YARA không dùng)")
    if re.search(r"\bstrings\s*:", r) and not re.search(r"\bcondition\s*:", r) and r.rstrip().endswith("}"):
        r = r.rstrip()[:-1].rstrip() + "\n    condition:\n        any of them\n}"
        fixes.append("thiếu condition: thêm 'any of them'")
    # Chuỗi "..." của YARA chỉ nhận escape \\ \" \t \n \r \xNN; SLM hay chép nguyên mã Python/PowerShell
    # (vd. \' hoặc C:\Users) -> "unexpected invalid". Nhân đôi dấu \ không hợp lệ bên trong chuỗi.
    def _fix_escapes(m: re.Match) -> str:
        def one(e: re.Match) -> str:   # xử lý từng cặp \X để "\\\\" hợp lệ không bị tách sai
            return e.group(0) if re.fullmatch(r'\\(?:[\\"tnr]|x[0-9A-Fa-f]{2})', e.group(0)) else "\\" + e.group(0)
        return re.sub(r'\\(?:x[0-9A-Fa-f]{2}|.)', one, m.group(0))
    r2 = re.sub(r'"(?:[^"\\\n]|\\.)*"', _fix_escapes, r)
    if r2 != r:
        r = r2
        fixes.append("sửa ký tự \\ không hợp lệ trong chuỗi")
    if any(ord(c) > 127 for c in r):
        r = _ascii(r)
        fixes.append("bỏ dấu / ký tự không phải ASCII")
    return r, fixes


def run(input: dict) -> dict:
    if yara is None:
        return {"error": "chưa cài yara-python"}
    rule = input.get("rule")
    if not isinstance(rule, str) or not rule.strip():
        return {"error": "thiếu 'rule' (toàn văn luật YARA)"}
    if len(rule) > MAX_RULE_CHARS:
        return {"error": f"luật quá dài (> {MAX_RULE_CHARS} ký tự)"}
    if re.search(r"^\s*include\s+\"", rule, flags=re.M):
        return {"error": "không cho phép 'include' trong luật"}
    fixes: list[str] = []
    rule, widened = fix_wide_only(rule)
    if widened:
        fixes.append("thêm 'ascii' cạnh 'wide' (wide một mình chỉ khớp UTF-16)")
    try:
        rules = yara.compile(source=rule, includes=False)
    except yara.Error as e:
        fixed, more = repair_rule(rule)
        fixes += more
        if not more:
            return {"error": f"lỗi cú pháp YARA: {e}",
                    "hint": "sửa luật theo đúng mẫu rồi gọi lại (rule <tên> { strings: ... condition: ... })",
                    "template": RULE_TEMPLATE}
        try:
            rules = yara.compile(source=fixed, includes=False)
        except yara.Error as e2:
            return {"error": f"lỗi cú pháp YARA: {e}; sau khi tự sửa ({', '.join(fixes)}) vẫn lỗi: {e2}",
                    "hint": "viết lại luật theo đúng mẫu, ngắn gọn, chỉ ký tự ASCII", "template": RULE_TEMPLATE}
        rule = fixed

    mal_dir = Path(input.get("_malicious_dir", PROJECT_ROOT / "data" / "malicious"))
    ben_dir = Path(input.get("_benign_dir", PROJECT_ROOT / "data" / "benign"))
    gt_dir = Path(input.get("_ground_truth", PROJECT_ROOT / "data" / "ground_truth"))
    dataset = "eval"
    if input.get("dataset") == "tune" and input.get("_tune_malicious_dir") and input.get("_tune_benign_dir"):
        t_mal, t_ben = Path(input["_tune_malicious_dir"]), Path(input["_tune_benign_dir"])
        if any(iter_samples(t_mal)) and any(iter_samples(t_ben)):
            dataset, mal_dir, ben_dir = "tune", t_mal, t_ben
            gt_dir = Path(input.get("_tune_ground_truth", t_mal.parent / "ground_truth"))
    gts = load_ground_truth(gt_dir)
    pw = input.get("_password")
    password = pw.encode() if isinstance(pw, str) and pw else None
    family = str(input.get("family") or "").strip().lower()
    behavior = str(input.get("behavior") or "").strip().lower()

    out: dict = {"compiled": True, "dataset": dataset, "lint_warnings": lint(rule)}
    if fixes:
        # Trả luật đã sửa để mô hình dùng đúng bản này trong final_answer.yara_rule.
        out["auto_fixed"] = fixes
        out["rule_used"] = rule

    root = Path(input.get("path", "."))
    source: list[bytes] = []
    if root.is_dir():
        own = _load_files(root)
        source = sorted(b for _, b in own)
        hit, hits = match_files(rules, own)
        out["current_package"] = {"matched": hit, "hits": hits}
        if not hit:
            # Log pyaacv buoi6e: mô hình viết "subprocess.run(download_command, shell=True)" trong khi mã thật có
            # thêm ", text=True" nên luật không khớp cả gói nguồn (TPR 0).
            out["hint"] = ("luật KHÔNG khớp cả gói đang phân tích: chép NGUYÊN VĂN chuỗi ngắn từ output read_file/"
                           "semgrep (vd. một IOC, một lời gọi hàm), đừng tự viết lại đoạn mã")

    is_source: set[str] = set()       # mẫu trong bộ độc chính là gói đang phân tích (so theo nội dung)

    def scan(d: Path, want_family: str | None) -> tuple[list[str], list[str], list[str]]:
        matched, missed, errors = [], [], []
        for sid, p in iter_samples(d):
            if want_family:
                fam, beh = family_of(gts.get(sid))
                if want_family not in (fam.lower(), beh.lower()):
                    continue
            try:
                files = sample_files(p, password)
                hit, _ = match_files(rules, files)
            except Exception as e:
                errors.append(f"{sid}: {type(e).__name__}")
                continue
            if source and sorted(b for _, b in files) == source:
                is_source.add(sid)
            (matched if hit else missed).append(sid)
        return matched, missed, errors

    mal_hit, mal_miss, mal_err = scan(mal_dir, family or None)
    if family and behavior and not (mal_hit or mal_miss):
        out["note"] = f"không có mẫu độc nào thuộc họ '{family}' trong ground_truth; dùng mẫu cùng loại '{behavior}'"
        family = behavior
        mal_hit, mal_miss, mal_err = scan(mal_dir, family)
    if family and not (mal_hit or mal_miss):
        out["note"] = f"không có mẫu độc nào thuộc họ/loại '{family}' trong ground_truth; dùng toàn bộ bộ độc"
        family = ""
        mal_hit, mal_miss, mal_err = scan(mal_dir, None)
    ben_hit, ben_ok, ben_err = scan(ben_dir, None)

    n_mal, n_ben = len(mal_hit) + len(mal_miss), len(ben_hit) + len(ben_ok)
    tpr = round(len(mal_hit) / n_mal, 3) if n_mal else None
    fpr = round(len(ben_hit) / n_ben, 3) if n_ben else None
    other_hit = [s for s in mal_hit if s not in is_source]
    n_other = n_mal - len(is_source)
    out.update({
        "malicious": {"total": n_mal, "matched": len(mal_hit), "missed": mal_miss[:10], "family_filter": family or None},
        "benign": {"total": n_ben, "false_positives": ben_hit[:10]},
        "tpr": tpr,
        "fpr": fpr,
        "tpr_other": round(len(other_hit) / n_other, 3) if n_other else None,
        "other_total": n_other,
        "meets_target": bool(tpr is not None and tpr >= 0.9 and fpr == 0),
        "errors": (mal_err + ben_err)[:5],
    })
    if not n_mal or not n_ben:
        out["warning"] = "bộ mẫu độc hoặc bộ sạch trống, TPR/FPR chưa có ý nghĩa"
    return out
