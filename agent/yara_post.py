"""Sinh luật YARA SAU khi có báo cáo (khi bật triage, agent dừng sớm và không tự viết YARA).

Luật dựng tất định, không dùng LLM nên không bịa chuỗi. Nguồn chuỗi, chia 3 nhóm:
- $ioc*: IOC có bằng chứng trong báo cáo (URL, IP, webhook, tên miền, đường dẫn).
- $code*: dòng mã thật tại các tín hiệu triage và evidence của báo cáo (đọc lại từ gói, cắt gọn
  thành đoạn đặc trưng, bỏ khoảng trắng đầu dòng).
- $api*: lời gọi API nhạy cảm (exec, b64decode, subprocess...) xuất hiện trong gói, để bắt biến thể
  cùng họ khi IOC đổi.

Mỗi IOC mạng có thêm một chuỗi `base64` để bắt biến thể giấu URL bằng base64 (ý từ luật biến thể Buổi 2 của thầy).

Chỉnh luật và chấm luật dùng hai bộ mẫu khác nhau:
1. Chỉnh trên bộ tune (data/train): FPR > 0 -> chặt hơn; TPR < 0.9 -> nới hơn. Giữ luật tốt nhất
   (FPR = 0 trước, rồi TPR cao).
2. Chấm ĐÚNG MỘT LẦN trên bộ eval, lấy số này vào báo cáo và không chỉnh tiếp theo nó.
3. Chấm thêm luật chỉ có IOC để so (`ioc_only`), không đưa luật này vào báo cáo.
"""

from __future__ import annotations

import re
from datetime import date
from pathlib import Path

from tools.common import SHARED_HOSTS, url_parts

MAX_IOC, MAX_CODE, MAX_API = 6, 6, 6
MIN_LEN, MAX_LEN = 8, 64
MAX_IOC_LEN = 256          # webhook Discord dài 121 ký tự: ngưỡng 120 cũ làm rơi đúng IOC quan trọng nhất (log suyo 24/12)
MAX_TRIES = 3
FILESIZE_MAX = "2MB"
NETWORK_IOC = re.compile(r"://|^[\w-]+(?:\.[\w-]+)+(?::\d+)?(?:/|$)")      # URL, tên miền, IP; không gồm đường dẫn file
NOT_CODE_TOOLS = ("hash_lookup", "fuzzy_similarity", "check_typosquat")

API_TOKENS = [
    "base64.b64decode", "b64decode(", "marshal.loads", "zlib.decompress", "exec(", "eval(", "__import__(",
    "subprocess.Popen", "subprocess.run", "os.system(", "os.popen(", "socket.socket(", "requests.post(",
    "urlopen(", "urlretrieve(", "getpass.getuser", "platform.node", "os.environ", "/api/webhooks/",
    "api.telegram.org", "Login Data", "Local State", "cmdclass",
]
GENERIC_CODE = re.compile(r"^(import |from |def |class |return\b|#|\)|\]|\}|pass\b)")


def _esc(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"')


def _uniq(xs: list[str]) -> list[str]:
    out: list[str] = []
    for x in xs:
        if x and x not in out:
            out.append(x)
    return out


def _code_piece(line: str) -> str:
    """Đoạn đặc trưng của một dòng mã: bỏ thụt lề, cắt ở MAX_LEN, không lấy dòng quá chung."""
    s = line.strip()
    if len(s) < MIN_LEN or GENERIC_CODE.match(s):
        return ""
    return s[:MAX_LEN]


def _read_line(root: Path | None, rel: str, line: int) -> str:
    if root is None or not rel or not line:
        return ""
    p = (root / rel).resolve()
    if root.resolve() not in p.parents or not p.is_file() or p.stat().st_size > 512 * 1024:
        return ""
    try:
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    return lines[line - 1] if 0 < line <= len(lines) else ""


def _ioc_values(report: dict) -> list[str]:
    """Chuỗi IOC cho luật, cái bền xếp trước: tên miền/IP (biến thể cùng họ hay đổi đường dẫn, ít đổi máy chủ), rồi webhook, token,
    URL trên dịch vụ dùng chung, cuối cùng là đường dẫn file."""
    hosts, links, paths = [], [], []
    for i in report.get("iocs") or []:
        v, kind = str((i or {}).get("value", "")).strip(), str((i or {}).get("type", ""))
        if kind == "path":
            paths.append(v)
        elif "://" in v:
            host = url_parts(v)[0]
            (links if not host or host in SHARED_HOSTS or kind == "webhook" else hosts).append(v if not host or host in SHARED_HOSTS or kind == "webhook" else host)
        else:
            (links if kind == "token" else hosts).append(v)
    return _uniq([v for v in hosts + links + paths if MIN_LEN <= len(v) <= MAX_IOC_LEN and v.lower() not in SHARED_HOSTS])


def collect(report: dict, root: Path | None = None, tri: dict | None = None) -> dict[str, list[str]]:
    iocs = _ioc_values(report)

    code: list[str] = []
    locs: list[tuple[str, int]] = []
    for b in report.get("behaviors") or []:
        ev = (b or {}).get("evidence") or {}
        if isinstance(ev, dict):
            loc = (str(ev.get("file", "")), int(ev.get("line") or 0))
            locs.append(loc)
            # Ưu tiên dòng mã gốc: snippet có thể đã gộp khoảng trắng. Tool tra cứu không trả mã nên bỏ.
            if not _read_line(root, *loc) and ev.get("snippet") and ev.get("tool") not in NOT_CODE_TOOLS:
                code.append(_code_piece(str(ev["snippet"]).splitlines()[0]))
    n_behaviors = len(locs)
    for s in (tri or {}).get("signals") or []:
        locs.append((str(s.get("file", "")), int(s.get("line") or 0)))
    own = [_code_piece(_read_line(root, f, n)) for f, n in locs[:n_behaviors]]
    # Dòng do triage đánh dấu chỉ là dấu hiệu chung (gói giả mạo chép cả mã của gói thật): dùng khi hành vi không cho dòng nào.
    code += own if any(own) else [_code_piece(_read_line(root, f, n)) for f, n in locs]
    code = [c for c in code if c and not c.endswith("…") and not any(c in i or i in c for i in iocs)]

    blob = ""
    if root is not None:
        for f, _ in locs:
            p = (root / f).resolve() if f else None
            if p and root.resolve() in p.parents and p.is_file() and p.stat().st_size <= 512 * 1024:
                blob += p.read_text(encoding="utf-8", errors="replace")
    blob += " ".join(code)
    api = [t for t in API_TOKENS if t in blob]
    return {"ioc": _uniq(iocs)[:MAX_IOC], "code": _uniq(code)[:MAX_CODE], "api": _uniq(api)[:MAX_API]}


# Các mức điều kiện, từ chặt tới nới. Bỏ mức nào thiếu nhóm chuỗi cần thiết.
def _conditions(g: dict[str, list[str]]) -> list[str]:
    n_api = len(g["api"])
    has = {k: bool(v) for k, v in g.items()}
    out = []
    if has["ioc"] and has["code"] and n_api >= 2:
        out.append("any of ($ioc*) and any of ($code*) and 2 of ($api*)")        # chặt
    if has["ioc"] or has["code"]:
        parts = [p for p, ok in (("any of ($ioc*)", has["ioc"]), ("2 of ($code*)" if len(g["code"]) >= 2
                 else "any of ($code*)", has["code"])) if ok]
        out.append(f"({' or '.join(parts)})" + (" and 1 of ($api*)" if n_api else ""))  # vừa
    if n_api >= 3:
        out.append(f"{min(3, n_api)} of ($api*)" + (" or any of ($ioc*)" if has["ioc"] else ""))  # nới: bắt biến thể
    return _uniq(out)


def _ioc_strings(i: int, v: str) -> list[str]:
    out = [f'        $ioc{i} = "{_esc(v)}" ascii wide nocase']
    if NETWORK_IOC.search(v) and v.isascii():
        # `base64` không dùng chung với nocase được nên phải là chuỗi riêng; "any of ($ioc*)" gồm cả hai.
        out.append(f'        $ioc{i}_b64 = "{_esc(v)}" base64')
    return out


def build_rule(report: dict, root: Path | None = None, tri: dict | None = None, level: int = 1,
               ioc_only: bool = False) -> str:
    g = collect(report, root, tri)
    conds = (["any of ($ioc*)"] if g["ioc"] else []) if ioc_only else _conditions(g)
    if not conds:
        return ""
    cond = conds[max(0, min(level, len(conds) - 1))]
    fam = report.get("family") or {}
    fname = fam.get("name") or fam.get("behavior_type") or "generic"
    name = "CMP198_PyPI_" + (re.sub(r"\W+", "_", str(fname)).strip("_") or "generic")
    pkg = report.get("package") or {}
    lines = [f"rule {name}", "{", "    meta:",
             '        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"',
             '        author = "agent"',
             f'        date = "{date.today().isoformat()}"',
             f'        hash = "{_esc(str(pkg.get("sha256", "")))}"',
             f'        package = "{_esc(str(pkg.get("name", "")))}=={_esc(str(pkg.get("version", "")))}"',
             f'        behavior = "{_esc(str(fam.get("behavior_type", "")))}"',
             "    strings:"]
    for k, vals in g.items():
        if f"${k}" not in cond:       # YARA báo lỗi nếu có chuỗi không dùng trong điều kiện
            continue
        for i, v in enumerate(vals):
            lines += _ioc_strings(i, v) if k == "ioc" else [f'        ${k}{i} = "{_esc(v)}" ascii']
    lines += ["    condition:", f"        filesize < {FILESIZE_MAX} and ({cond})", "}"]
    return "\n".join(lines) + "\n"


def run_post_yara(reg, report: dict, root: Path | None = None, tri: dict | None = None) -> dict:
    """Dựng luật, chỉnh tối đa MAX_TRIES lần trên bộ tune, chấm một lần trên bộ eval rồi ghi vào báo cáo."""
    g = collect(report, root, tri)
    n_levels = len(_conditions(g))
    if not n_levels:
        return {"status": "skipped", "reason": "không có IOC/mã/API đủ đặc trưng để làm chuỗi YARA"}
    rf = report.get("family") or {}
    # Mục tiêu là TPR trên mẫu CÙNG HỌ (CLAUDE.md mục 6); chỉ lọc theo loại hành vi khi chưa biết họ.
    target = {"family": rf.get("name") or rf.get("behavior_type") or "", "behavior": rf.get("behavior_type") or ""}
    level, tried, runs = min(1, n_levels - 1), set(), []
    for _ in range(MAX_TRIES):
        if level in tried:
            break
        tried.add(level)
        rule = build_rule(report, root, tri, level)
        res = reg.call("yara_generate_test", {"rule": rule, "dataset": "tune", **target})
        out = res.output if isinstance(res.output, dict) else {}
        if not res.ok or out.get("error"):
            runs.append({"level": level, "error": str(out.get("error", ""))[:200]})
            break
        tpr, fpr = out.get("tpr"), out.get("fpr")
        runs.append({"level": level, "rule": str(out.get("rule_used") or rule), "tpr": tpr, "fpr": fpr,
                     "meets_target": bool(out.get("meets_target")), "out": out,
                     "self": bool((out.get("current_package") or {}).get("matched", True))})
        if not runs[-1]["self"]:      # luật không bắt được cả gói nguồn (địa chỉ nằm trong lớp mã hoá) -> nới hơn
            level += 1
            if level < n_levels:
                continue
            break
        if out.get("meets_target"):
            break
        if fpr:                       # bắt nhầm gói sạch -> chặt hơn
            level -= 1
        elif tpr is not None and tpr < 0.9:   # sót mẫu cùng họ -> nới hơn
            level += 1
        if not 0 <= level < n_levels:
            break
    ok = [r for r in runs if "rule" in r]
    if not ok:
        return {"status": "error", "runs": runs}
    best = max(ok, key=lambda r: (r["self"], r["meets_target"], r["fpr"] == 0, r["tpr"] if r["tpr"] is not None else -1))
    st = {"status": "ok", "tuned_on": "tune" if best["out"].get("dataset") == "tune" else "eval",
          "tries": len(runs), "levels": [r["level"] for r in runs], "level": best["level"]}
    if st["tuned_on"] == "tune":
        st["tune"] = {"tpr": best["tpr"], "fpr": best["fpr"]}
        res = reg.call("yara_generate_test", {"rule": best["rule"], **target})
        final = res.output if res.ok and isinstance(res.output, dict) else {}
        if not final:
            st["eval_error"] = str((res.output or {}).get("error", ""))[:200]
    else:
        # Không có data/train: chỉnh và chấm cùng một bộ, số này lạc quan hơn thực tế.
        final = best["out"]
        st["warning"] = "chưa có bộ tune (data/train), luật chỉnh và chấm trên cùng bộ eval nên TPR/FPR lạc quan"
    report["yara_rule"] = best["rule"]
    report["yara_test"] = {"tpr": final.get("tpr"), "fpr": final.get("fpr")}
    st.update(report["yara_test"], tpr_other=final.get("tpr_other"), other_total=final.get("other_total"),
              family_filter=(final.get("malicious") or {}).get("family_filter"),
              meets_target=bool(final.get("meets_target")))
    if ioc_rule := build_rule(report, root, tri, ioc_only=True):
        res = reg.call("yara_generate_test", {"rule": ioc_rule, **target})
        if res.ok and isinstance(res.output, dict):
            st["ioc_only"] = {k: res.output.get(k) for k in ("tpr", "fpr", "tpr_other")}
    return st
