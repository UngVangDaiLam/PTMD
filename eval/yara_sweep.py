"""Đem luật YARA mà agent đã sinh ra quét lại toàn bộ gói đã chấm: luật dùng lại được cho gói khác không?

    python -m eval.yara_sweep eval/results/<thư mục>                    # một đợt chạy
    python -m eval.yara_sweep eval/results/<50 gói> eval/results/<150 gói> --out reports/yara-200.md

Chạy SAU `eval.run_eval`, không gọi LLM, không đụng tới agent. Trả lời ba câu:
1. Mỗi luật bắt được bao nhiêu gói độc KHÁC (không tính gói sinh ra nó), bao nhiêu gói cùng họ?
2. Có bắt nhầm gói sạch nào không?
3. Quét bằng YARA nhanh hơn chạy agent bao nhiêu?

AN TOÀN: giải nén bằng tools.samples, chỉ so byte, không chạy gì của mẫu. Có mẫu độc thì chỉ chạy trong VM
(CMP198_SANDBOX=1). Báo cáo chỉ gồm tên mẫu và số đếm, không chép mã hay IOC.
"""

from __future__ import annotations

import argparse
import csv
import os
import sys
import time
from pathlib import Path

from eval.run_eval import load_results
from tools.samples import family_of, load_ground_truth
from tools.yara_tool import SCAN_TIMEOUT_S, sample_files

PROJECT_ROOT = Path(__file__).resolve().parent.parent
LISTS = ("data/malicious_list.csv", "data/mo_rong_malicious_list.csv")
SETS = ("malicious", "benign")


def load_families(gt_dir: Path, lists: list[Path]) -> dict[str, str]:
    """Họ của từng mẫu theo danh sách của nhóm, đáp án ground_truth thì ưu tiên hơn. Không dùng họ do agent đoán."""
    out: dict[str, str] = {}
    for p in lists:
        if p.is_file():
            with open(p, encoding="utf-8-sig", newline="") as f:
                out.update({r["sample_id"]: r["family"] for r in csv.DictReader(f) if r.get("family")})
    for sid, gt in load_ground_truth(gt_dir).items():
        if fam := family_of(gt)[0]:
            out[sid] = fam
    return out


def collect(dirs: list[Path], run: int) -> dict[str, dict]:
    """{sample: {set, file, rule, seconds}} của một lần chạy, gộp nhiều thư mục kết quả. Bỏ bộ injection."""
    out: dict[str, dict] = {}
    for d in dirs:
        for r in load_results(d):
            if r.get("set") not in SETS or r.get("run") != run or not r.get("ok"):
                continue
            if r["sample"] in out:
                raise ValueError(f"mẫu {r['sample']} có trong nhiều thư mục kết quả, chỉ đưa một thư mục cho mỗi mẫu")
            out[r["sample"]] = {"set": r["set"], "file": r["file"], "seconds": float(r.get("seconds") or 0),
                                "rule": str((r.get("report") or {}).get("yara_rule") or "").strip()}
    return out


def sweep(samples: dict[str, dict], password: bytes | None) -> dict:
    """Biên dịch mọi luật thành một bộ, quét mỗi gói một lượt. Trả {hits: {mẫu: {luật}}, bad_rules, errors, seconds}."""
    import yara
    good: dict[str, str] = {}
    bad: dict[str, str] = {}
    for sid, s in samples.items():
        if s["rule"]:
            try:
                yara.compile(source=s["rule"], includes=False)
                good[sid] = s["rule"]
            except yara.Error as e:
                bad[sid] = str(e)[:150]
    hits: dict[str, set[str]] = {}
    errors: dict[str, str] = {}
    t0 = time.perf_counter()
    if good:
        rules = yara.compile(sources=good, includes=False)      # mỗi luật một namespace = mẫu sinh ra nó
        for sid, s in samples.items():
            p = Path(s["file"])
            try:
                found: set[str] = set()
                for _, data in sample_files(p if p.is_absolute() else PROJECT_ROOT / p, password):
                    found |= {m.namespace for m in rules.match(data=data, timeout=SCAN_TIMEOUT_S * 3)}
                hits[sid] = found
            except Exception as e:   # một gói hỏng không làm dừng cả đợt
                errors[sid] = f"{type(e).__name__}: {e}"[:150]
    return {"rules": sorted(good), "hits": hits, "bad_rules": bad, "errors": errors,
            "seconds": round(time.perf_counter() - t0, 2)}


def analyze(samples: dict[str, dict], sw: dict, families: dict[str, str]) -> dict:
    hits = sw["hits"]
    mal = [s for s in hits if samples[s]["set"] == "malicious"]
    ben = [s for s in hits if samples[s]["set"] == "benign"]
    rows = []
    for src in sw["rules"]:
        fam = families.get(src, "")
        others = [s for s in mal if s != src]
        kin = [s for s in others if fam and families.get(s) == fam]
        rows.append({"source": src, "source_set": samples[src]["set"], "family": fam,
                     "self": src in hits.get(src, ()),
                     "kin_total": len(kin), "kin_hit": sum(src in hits[s] for s in kin),
                     "other_hit": sum(src in hits[s] for s in others),
                     "false_positives": [s for s in ben if s != src and src in hits[s]]})
    from_mal = {r["source"] for r in rows if r["source_set"] == "malicious"}
    fams = [families.get(s, "") for s in mal]
    has_kin = [s for s in mal if families.get(s) and fams.count(families[s]) > 1]
    caught = lambda s: bool((hits[s] & from_mal) - {s})
    return {"rows": rows, "malicious": len(mal), "benign": len(ben), "rules_from_malicious": len(from_mal),
            "rules_from_benign": len(rows) - len(from_mal),
            # Bỏ luật của chính gói đó: giống tình huống gói mới xuất hiện, chỉ có luật sinh từ các gói khác.
            "caught_by_others": sum(map(caught, mal)),
            "has_kin": len(has_kin), "has_kin_caught": sum(map(caught, has_kin)),
            "benign_hit": [s for s in ben if hits[s] & from_mal]}


def _pct(a: int, b: int) -> str:
    return f"{a}/{b} ({100 * a / b:.0f}%)" if b else "không có mẫu"


def render(samples: dict[str, dict], sw: dict, an: dict) -> str:
    n = an["malicious"] + an["benign"]
    agent_s = sum(s["seconds"] for s in samples.values())
    clean = sum(not r["false_positives"] for r in an["rows"])
    L = ["# Dùng lại luật YARA do agent sinh", "",
         f"Quét {n} gói ({an['malicious']} độc, {an['benign']} sạch) bằng {len(an['rows'])} luật: "
         f"{an['rules_from_malicious']} luật sinh từ gói độc, {an['rules_from_benign']} luật sinh từ gói sạch bị agent báo nhầm.", "",
         "| Câu hỏi | Kết quả |", "|---|---|",
         f"| Gói độc bị bắt bởi luật sinh từ gói KHÁC | {_pct(an['caught_by_others'], an['malicious'])} |",
         f"| Riêng gói độc có ít nhất một gói cùng họ trong bộ | {_pct(an['has_kin_caught'], an['has_kin'])} |",
         f"| Gói sạch bị luật sinh từ gói độc bắt nhầm | {_pct(len(an['benign_hit']), an['benign'])} |",
         f"| Luật không bắt nhầm gói sạch nào khác | {_pct(clean, len(an['rows']))} |",
         f"| Tổng thời gian quét YARA | {sw['seconds']:.1f} giây |",
         f"| Tổng thời gian agent chạy các gói này | {agent_s:.0f} giây |", "",
         "Gói mà cả bộ chỉ có một mẫu thuộc họ đó thì gần như không luật nào khác bắt được, nên nhìn dòng thứ hai.", "",
         "| Luật sinh từ | Bộ | Họ | Khớp gói nguồn | Cùng họ | Gói độc khác | Bắt nhầm gói sạch |", "|---|---|---|---|---|---|---|"]
    for r in sorted(an["rows"], key=lambda r: (-len(r["false_positives"]), -r["other_hit"], r["source"])):
        L.append(f"| {r['source']} | {r['source_set']} | {r['family']} | {'có' if r['self'] else 'KHÔNG'} | "
                 f"{r['kin_hit']}/{r['kin_total']} | {r['other_hit']} | {', '.join(r['false_positives']) or '0'} |")
    for title, d in (("Luật không biên dịch được", sw["bad_rules"]), ("Gói không quét được", sw["errors"])):
        if d:
            L += ["", f"## {title}", ""] + [f"- {k}: {v}" for k, v in d.items()]
    return "\n".join(L) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m eval.yara_sweep", description="Quét lại bộ mẫu bằng luật YARA agent đã sinh")
    ap.add_argument("results", nargs="+", help="thư mục kết quả của eval.run_eval")
    ap.add_argument("--run", type=int, default=1, help="dùng luật của lần chạy thứ mấy")
    ap.add_argument("--gt", default=str(PROJECT_ROOT / "data/ground_truth"))
    ap.add_argument("--password", default="infected", help="mật khẩu zip của bộ mẫu")
    ap.add_argument("--out", help="file .md; bỏ trống thì ghi yara-sweep.md vào thư mục kết quả đầu tiên")
    a = ap.parse_args(argv)
    samples = collect([Path(d) for d in a.results], a.run)
    if any(s["set"] == "malicious" for s in samples.values()) and os.environ.get("CMP198_SANDBOX") != "1":
        print("Từ chối chạy: có mẫu độc, chỉ mở trong VM cô lập (CMP198_SANDBOX=1).", file=sys.stderr)
        return 3
    if not any(s["rule"] for s in samples.values()):
        print("không có luật YARA nào trong kết quả này", file=sys.stderr)
        return 2
    sw = sweep(samples, a.password.encode() if a.password else None)
    an = analyze(samples, sw, load_families(Path(a.gt), [PROJECT_ROOT / p for p in LISTS]))
    out = Path(a.out) if a.out else Path(a.results[0]) / "yara-sweep.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    md = render(samples, sw, an)
    out.write_text(md, encoding="utf-8")
    sys.stdout.reconfigure(encoding="utf-8")
    print(md.split("| Luật sinh từ |")[0] + f"-> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
