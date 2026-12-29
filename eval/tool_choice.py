"""Chấm TỪNG LẦN mô hình chọn tool: có dựa trên dấu hiệu đã thấy không, và có hơn chọn bừa không.

    python -m eval.tool_choice eval/results/<thư mục>            # đọc results.jsonl và nhật ký của nó
    python -m eval.tool_choice logs/<a>.jsonl logs/<b>.jsonl     # hoặc đọc thẳng nhật ký

Ghi `tool_choice.md` (bảng cho báo cáo) và `tool_choice.csv` (từng lần chọn, để chấm tay) vào <thư mục>/score
hoặc `--out`. Chỉ đọc nhật ký, không mở mẫu, không gọi mô hình. Chỉ dùng cho luồng triage (có bằng chứng mã E).

Cách chấm:
- Một lần chọn là HỢP LÝ khi tình huống ngay trước đó thoả điều kiện của tool (hàm `judge`, theo đúng hướng dẫn
  trong agent/prompts.py). Chỉ dùng dữ liệu mô hình ĐÃ thấy trước khi chọn.
- Chọn bừa: ở đúng tình huống đó, bốc đều một tool trong số đang mở và chưa chạy. Tính thẳng xác suất trúng tool
  hợp lý, không cần bốc thật. Với read_file, decode_string thì coi như chọn bừa cũng điền đúng tham số, nên mốc này
  có lợi cho phía chọn bừa.
- Khoảng tin cậy 95% của hiệu số: bootstrap theo GÓI, vì các lần chọn trong cùng một gói không độc lập.

Giới hạn: đây là mức bám hướng dẫn, không phải bằng chứng mô hình "hiểu". Lý do mô hình viết (`thought`) chỉ được kiểm
xem mã E có thật không; lý do có đúng nội dung không thì phải đọc tay cột `thought` trong file csv.
"""

from __future__ import annotations

import argparse
import csv
import json
import random
import re
import sys
from collections import defaultdict
from pathlib import Path

from agent.triage import AUTORUN_FILES, LEVELS, allowed_tools
from tools.registry import TOOLS

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SCANNERS = ("semgrep_scan", "guarddog_scan")
RUN_ONCE = {"semgrep_scan", "guarddog_scan", "hash_lookup", "check_typosquat", "fuzzy_similarity"}  # chạy lại không có gì mới
EVIDENCE = re.compile(r"^(E\d+) \[([^\]]*)\](?: ([^|\n]+?)(?::(\d+))?(?= \||$))?", re.M)
SHOWN = re.compile(r"^(E\d+) (\S+) dòng \d+-\d+, xem vì ", re.M)       # đoạn mã code đưa ở bước kiểm chứng
ENCODED = re.compile(r"giải mã chuỗi ẩn|base64|obfuscat|decoded", re.I)
B64 = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
ONE_MORE = "được gọi thêm ĐÚNG MỘT tool read_file"     # agent/prompts.verify_notice: chỉ còn hai tool được phép
NO_MORE = ("Không gọi thêm tool",)                     # các lời nhắc khác: không còn tool nào được phép
CITED = re.compile(r"\bE\d+\b")
RANDOM_ROUNDS = 2000


def load_log(path: Path) -> list[dict]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:        # dòng cuối bị cắt khi máy tắt giữa chừng
            continue
        if isinstance(rec, dict):
            rows.append(rec)
    return rows


class State:
    """Những gì mô hình đã thấy trước một lần chọn."""

    def __init__(self, first_obs: str) -> None:
        self.level = m.group(1) if (m := re.search(r'"level": "(\w+)"', first_obs)) else "low"
        self.package = m.group(1) if (m := re.search(r'"package": "([^"]*)"', first_obs)) else ""
        self.evidence: dict[str, dict] = {}
        self.text = ""
        self.done: set[str] = set()         # tool đã chạy xong
        self.calls: set[str] = set()        # tool + tham số đã gọi
        self.only: set[str] | None = None   # tool còn được phép sau lời nhắc dừng, None là không giới hạn
        self.see(first_obs)

    def see(self, obs: str) -> None:
        self.text += "\n" + obs
        for m in EVIDENCE.finditer(obs):
            self.evidence.setdefault(m.group(1), {"label": m.group(2), "file": m.group(3) or ""})
        for m in SHOWN.finditer(obs):
            self.evidence.setdefault(m.group(1), {"label": "đoạn mã", "file": m.group(2)})
        if ONE_MORE in obs:
            self.only = {"read_file", "decode_string"}
        elif any(t in obs for t in NO_MORE):
            self.only = set()
        for lv in re.findall(r"nâng mức lên (\w+)", obs):
            if lv in LEVELS and LEVELS.index(lv) > LEVELS.index(self.level):
                self.level = lv

    @property
    def files(self) -> set[str]:
        return {e["file"].lower() for e in self.evidence.values() if e["file"]}

    @property
    def in_code(self) -> bool:
        return any(e["file"] for e in self.evidence.values())

    @property
    def rule_hit(self) -> bool:
        return any(e["label"].startswith(("cmp198-", "threat-")) for e in self.evidence.values())

    @property
    def encoded(self) -> bool:
        return any(ENCODED.search(e["label"]) for e in self.evidence.values()) or any(
            # đủ cả chữ hoa, chữ thường, số: tránh nhận nhầm đường dẫn và mã băm hex
            re.search("[A-Z]", s) and re.search("[a-z]", s) and re.search("[0-9]", s) for s in B64.findall(self.text))


def _similar_name(name: str) -> bool:
    from tools.typosquat import check, load_top
    return bool(name) and bool(check(name, load_top()).get("typosquat_suspected"))


def judge(tool: str, st: State, args: object = None) -> tuple[bool, str]:
    """Tình huống `st` có cần `tool` không. `args` là None khi chỉ xét tool (tính mốc chọn bừa)."""
    a = args if isinstance(args, dict) else {}
    if tool in RUN_ONCE and tool in st.done:
        return False, "tool này đã chạy, kết quả không đổi"
    if tool in SCANNERS:
        return (True, "có dấu hiệu trong mã cần xác nhận") if st.in_code else (False, "chưa có dấu hiệu nào trong mã")
    if tool == "read_file":
        if not st.in_code:
            return False, "không có bằng chứng nào trỏ tới file"
        if args is None:
            return True, "có bằng chứng trỏ tới file"
        path = str(a.get("path", "")).replace("\\", "/").removeprefix("./").lower()
        if path in st.files:
            return True, "đọc đúng file có bằng chứng"
        if path.rsplit("/", 1)[-1] in AUTORUN_FILES:
            return True, "đọc file tự chạy"
        return False, "file được đọc không có bằng chứng nào trỏ tới"
    if tool == "decode_string":
        if not st.encoded:
            return False, "chưa thấy chuỗi mã hoá nào"
        if args is None:
            return True, "có chuỗi mã hoá"
        s = str(a.get("data") or a.get("string") or a.get("text") or "").strip()
        # So phần đầu: dòng mã dài bị cắt bớt khi đưa cho mô hình.
        return (True, "giải đúng chuỗi đã thấy") if len(s) >= 4 and s[:24] in st.text \
            else (False, "chuỗi đem giải không có trong kết quả trước đó")
    if tool == "hash_lookup":
        if st.level == "low":
            return True, "mã ít dấu hiệu, hỏi nguồn bên ngoài"
        return (True, "đã quét mã mà chưa kết luận được") if st.done & set(SCANNERS) \
            else (False, "mã có dấu hiệu mà chưa quét")
    if tool == "check_typosquat":
        if st.level == "low":
            return True, "mã ít dấu hiệu, xét tên gói"
        return (True, "tên giống gói phổ biến") if _similar_name(st.package) else (False, "tên không giống gói phổ biến nào")
    if tool == "fuzzy_similarity":
        return (True, "đã có rule trúng, tìm mẫu cùng họ") if st.rule_hit else (False, "chưa có rule nào trúng")
    return False, "tool không cần gọi lại" if tool == "read_metadata" else "tool không có trong danh sách"


def choices(log: list[dict], unavailable: set[str] = frozenset()) -> list[dict] | None:
    """Mọi lần mô hình chọn tool trong một nhật ký. None nếu không phải luồng triage."""
    if not log or not str(log[0].get("thought", "")).startswith("triage tự động"):
        return None
    st = State(str(log[0].get("observation_summary", "")))
    out: list[dict] = []
    by_step: dict[int, list[dict]] = defaultdict(list)
    for r in log[1:]:
        by_step[int(r.get("step") or 0)].append(r)
    for step in sorted(by_step):
        # Trong một bước, bản ghi của code có thể đứng trước lời gọi của mô hình: chấm lời gọi trước rồi mới cập nhật.
        for r in by_step[step]:
            tool = str(r.get("action", ""))
            if not r.get("tokens") or tool.startswith("final_answer") or tool in ("parse_error", "llm_error"):
                continue
            tool = tool.removesuffix("_skipped")        # mô hình vẫn gọi tool sau khi đã được báo dừng
            key = json.dumps([tool, r.get("action_input")], sort_keys=True, ensure_ascii=False, default=str)
            open_now = [t for t in allowed_tools(st.level) if t not in unavailable and (st.only is None or t in st.only)]
            args = r.get("action_input") if isinstance(r.get("action_input"), dict) else {}
            if key in st.calls:
                ok, why = False, "gọi lại y hệt lần trước"
            elif st.only is not None and tool not in st.only:
                ok, why = False, "đã được báo không gọi thêm tool này"
            elif tool in TOOLS and tool not in open_now and tool != "read_metadata":
                ok, why = False, "tool chưa mở ở mức này hoặc không dùng được"
            else:
                ok, why = judge(tool, st, args)
            pool = [t for t in open_now if not (t in RUN_ONCE and t in st.done)]
            cited = CITED.findall(str(r.get("thought", "")))
            out.append({
                "step": step, "level": st.level, "tool": tool, "input": json.dumps(args, ensure_ascii=False)[:200],
                "ok": ok, "why": why, "chance": sum(judge(t, st)[0] for t in pool) / len(pool) if pool else 0.0,
                "encoded": st.encoded, "decode_open": "decode_string" in pool,
                "cite": "không trích" if not cited else "có thật" if all(c in st.evidence for c in cited) else "không tồn tại",
                "thought": str(r.get("thought", ""))[:400],
            })
            st.calls.add(key)
        for r in by_step[step]:
            tool, obs = str(r.get("action", "")), str(r.get("observation_summary", ""))
            if tool in TOOLS:
                st.see(obs)
                if not obs.startswith(('"error"', '"note"')):
                    st.done.add(tool)
    return out


def rate(rows: list[dict], key: str = "ok") -> float | None:
    return sum(float(r[key]) for r in rows) / len(rows) if rows else None


def gain_interval(rows: list[dict], rounds: int = RANDOM_ROUNDS) -> tuple[float, float] | None:
    """Khoảng 95% của (mô hình - chọn bừa), lấy mẫu lại theo gói. None khi dưới 5 gói: quá ít để ước lượng."""
    groups: dict[str, list[float]] = defaultdict(list)
    for r in rows:
        groups[r["sample"]].append(float(r["ok"]) - r["chance"])
    sums = [(sum(v), len(v)) for v in groups.values()]
    if len(sums) < 5:
        return None
    rng = random.Random(0)
    vals = []
    for _ in range(rounds):
        pick = rng.choices(sums, k=len(sums))
        vals.append(sum(s for s, _ in pick) / sum(n for _, n in pick))
    vals.sort()
    return vals[int(0.025 * rounds)], vals[int(0.975 * rounds) - 1]


def same_path(rows: list[dict]) -> tuple[int, int]:
    """(số gói chọn đúng cùng dãy tool ở mọi lần chạy, số gói có từ 2 lần chạy)."""
    runs: dict[str, dict[object, list[str]]] = defaultdict(lambda: defaultdict(list))
    for r in rows:
        runs[r["sample"]][r["run"]].append(r["tool"])
    multi = [list(v.values()) for v in runs.values() if len(v) > 1]
    return sum(all(p == v[0] for p in v) for v in multi), len(multi)


def _find_log(name: str, out_dir: Path) -> Path | None:
    """Nhật ký ghi theo đường dẫn trong VM; chép sang máy khác thì tìm lại theo tên file."""
    p = Path(name) if Path(name).is_absolute() else PROJECT_ROOT / name
    if p.is_file():
        return p
    base = name.replace("\\", "/").rsplit("/", 1)[-1]
    return next((q for d in (out_dir, PROJECT_ROOT / "logs") if d.is_dir() for q in sorted(d.rglob(base))), None)


def collect(paths: list[Path]) -> tuple[list[dict], dict]:
    rows: list[dict] = []
    info = {"logs": 0, "missing": 0, "not_triage": 0, "no_choice": 0}
    todo: list[tuple[Path | None, dict, set[str]]] = []
    for p in paths:
        if p.is_dir():
            from eval.run_eval import load_results
            for r in load_results(p):
                if r.get("ok"):
                    un = ((r.get("report") or {}).get("stats") or {}).get("tools_unavailable") or []
                    todo.append((_find_log(str(r.get("log_file") or ""), p) if r.get("log_file") else None,
                                 {"set": r.get("set"), "sample": f"{r.get('set')}/{r.get('sample')}", "run": r.get("run")}, set(un)))
        else:
            todo.append((p, {"set": "", "sample": p.stem, "run": 1}, set()))
    for log, meta, un in todo:
        if log is None:
            info["missing"] += 1
            continue
        got = choices(load_log(log), un)
        if got is None:
            info["not_triage"] += 1
            continue
        info["logs"] += 1
        info["no_choice"] += not got
        rows += [{**meta, **g} for g in got]
    return rows, info


def _pct(x: float | None) -> str:
    return "không có dữ liệu" if x is None else f"{100 * x:.1f}%".replace(".", ",")


def to_markdown(rows: list[dict], info: dict) -> str:
    out = ["# Chấm việc mô hình chọn công cụ", "",
           f"Đọc {info['logs']} nhật ký, {len(rows)} lần mô hình chọn tool, {len({r['sample'] for r in rows})} gói."]
    if info["no_choice"]:
        out.append(f"{info['no_choice']} lần chạy mô hình kết luận luôn, không chọn tool nào.")
    if info["missing"] or info["not_triage"]:
        out.append(f"**Không chấm được:** {info['missing']} nhật ký không tìm thấy, {info['not_triage']} nhật ký không phải luồng triage.")
    if not rows:
        return "\n".join(out + ["", "Không có lần chọn nào để chấm.", ""])
    ci = gain_interval(rows)
    gain = rate(rows) - rate(rows, "chance")
    out += ["", "## 1. So với chọn bừa", "",
            "| | Tỉ lệ chọn hợp lý |", "|---|---|",
            f"| Mô hình | {_pct(rate(rows))} ({sum(r['ok'] for r in rows)}/{len(rows)}) |",
            f"| Chọn bừa trong số tool đang mở, chưa chạy | {_pct(rate(rows, 'chance'))} |",
            f"| Chênh lệch | {100 * gain:+.1f} điểm %".replace(".", ",")
            + (f", khoảng 95%: {100 * ci[0]:+.1f} đến {100 * ci[1]:+.1f}".replace(".", ",") if ci else ", dưới 5 gói nên không tính khoảng tin cậy") + " |", ""]
    if ci:
        out += ["Mô hình chọn tốt hơn chọn bừa." if ci[0] > 0 else "Mô hình chọn **kém hơn** chọn bừa." if ci[1] < 0
                else "**Chưa kết luận được** mô hình hơn chọn bừa: khoảng tin cậy chứa 0.", ""]

    def table(title: str, field: str, head: str) -> list[str]:
        t = [title, "", f"| {head} | Số lần | Hợp lý | Chọn bừa |", "|---|---|---|---|"]
        for v in sorted({str(r[field]) for r in rows}):
            g = [r for r in rows if str(r[field]) == v]
            t.append(f"| {v or '(không rõ)'} | {len(g)} | {_pct(rate(g))} | {_pct(rate(g, 'chance'))} |")
        return t + [""]

    out += table("## 2. Theo công cụ", "tool", "Công cụ") + table("## 3. Theo mức nghi ngờ lúc chọn", "level", "Mức")
    if any(r["set"] for r in rows):
        out += table("## 4. Theo bộ mẫu", "set", "Bộ")
    bad: dict[str, int] = defaultdict(int)
    for r in rows:
        if not r["ok"]:
            bad[f"{r['tool']}: {r['why']}"] += 1
    out += ["## 5. Vì sao bị chấm không hợp lý", ""]
    out += [f"- {n} lần, {k}" for k, n in sorted(bad.items(), key=lambda x: (-x[1], x[0]))] or ["Không có lần nào."]

    can = [r for r in rows if r["decode_open"]]
    yes, no = [r for r in can if r["encoded"]], [r for r in can if not r["encoded"]]
    share = lambda g: _pct(sum(r["tool"] == "decode_string" for r in g) / len(g)) if g else "không có dữ liệu"  # noqa: E731
    out += ["", "## 6. Có đổi lựa chọn theo dấu hiệu không", "",
            "Nếu mô hình chọn theo bằng chứng thì phải gọi `decode_string` nhiều hơn khi có chuỗi mã hoá.", "",
            "| Lúc chọn | Số lần | Gọi decode_string |", "|---|---|---|",
            f"| Có chuỗi mã hoá | {len(yes)} | {share(yes)} |", f"| Không có | {len(no)} | {share(no)} |", "",
            "## 7. Lý do mô hình tự viết (`thought`)", "", "| Mã E trong lý do | Số lần |", "|---|---|"]
    out += [f"| {k} | {sum(r['cite'] == k for r in rows)} |" for k in ("có thật", "không tồn tại", "không trích")]
    same, multi = same_path(rows)
    out += ["", "\"Có thật\" chỉ nghĩa là mã E đã xuất hiện trước đó. Lý do có đúng với mã E hay không thì phải đọc tay cột `thought` trong file csv.",
            "", "## 8. Ổn định", "",
            f"{same}/{multi} gói chọn đúng cùng một dãy công cụ ở mọi lần chạy." if multi else "Mỗi gói mới chạy một lần, chưa đo được.",
            "", "## Giới hạn", "",
            "- Điều kiện hợp lý do nhóm đặt theo hướng dẫn trong prompt, nên bảng này đo mức bám hướng dẫn, không đo mức hiểu.",
            "- Chỉ chấm lần chọn do mô hình quyết. Tool do code tự chạy không tính.",
            "- Chọn đúng tool không có nghĩa là kết luận đúng. Kết luận chấm riêng ở `eval.metrics`.", ""]
    return "\n".join(out)


FIELDS = ("sample", "run", "step", "level", "tool", "input", "ok", "why", "chance", "cite", "thought")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Chấm từng lần mô hình chọn tool và so với chọn bừa")
    ap.add_argument("paths", nargs="+", type=Path, help="thư mục kết quả của run_eval, hoặc file nhật ký .jsonl")
    ap.add_argument("--out", type=Path, help="thư mục ghi kết quả (mặc định <thư mục đầu>/score)")
    a = ap.parse_args(argv)
    if missing := [str(p) for p in a.paths if not p.exists()]:
        print(f"không tìm thấy: {', '.join(missing)}", file=sys.stderr)
        return 2
    rows, info = collect(a.paths)
    out = a.out or (a.paths[0] / "score" if a.paths[0].is_dir() else Path("reports"))
    out.mkdir(parents=True, exist_ok=True)
    (out / "tool_choice.md").write_text(to_markdown(rows, info), encoding="utf-8")
    with open(out / "tool_choice.csv", "w", encoding="utf-8-sig", newline="") as fh:
        w = csv.DictWriter(fh, FIELDS, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            # Nhật ký chứa chuỗi do mẫu đặt: chặn Excel hiểu ô bắt đầu bằng =, +, -, @ là công thức.
            w.writerow({k: "'" + v if isinstance(v, str) and v[:1] in "=+-@" else v for k, v in r.items()})
    print(f"{len(rows)} lần chọn từ {info['logs']} nhật ký -> {out / 'tool_choice.md'}")
    if info["missing"]:
        print(f"cảnh báo: không tìm thấy {info['missing']} nhật ký", file=sys.stderr)
    return 0 if rows else 1


if __name__ == "__main__":
    raise SystemExit(main())
