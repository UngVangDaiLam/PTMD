"""Ghép nhiều thư mục kết quả thành bảng so sánh cho báo cáo (CLAUDE.md mục 8, eval/experiment_plan.md).

    # TN1: chỉ GuardDog so với agent (mỗi model một thư mục)
    python -m eval.compare eval/results/<..>_guarddog eval/results/<..>_tn1-7b eval/results/<..>_tn1-3b \
        --out reports/so-sanh-tn1.md
    # TN2: có và không có lớp <data>
    python -m eval.compare eval/results/<..>_tn2-guard eval/results/<..>_tn2-noguard --out reports/so-sanh-tn2.md

Mặc định chỉ so trên các gói mà MỌI cấu hình đều có ít nhất một kết quả hợp lệ (experiment_plan:
"so sánh hai phương án trên các gói cả hai chấm được"); số lần lỗi chạy vẫn lấy trên toàn bộ.
`--all` để chấm mỗi cấu hình trên toàn bộ gói của nó.

Chỉ đọc JSON đã có (manifest, results.jsonl, log, ground truth, claims_review.csv), không mở mẫu.
Nhãn chấm tay đọc từ <thư mục>/score/claims_review.csv nếu đã chạy `python -m eval.metrics` và chấm tay.
Ghi <out>.md và <out>.json (cùng tên).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from eval.metrics import (
    BIA, CHO_CHAM_TAY, DUNG, SAI, _rate, fmt_rate, load_review, record_label, score_results,
)

CLAIM_TYPES = ("ioc", "attack", "behavior")
EFF_KEYS = ("steps", "tool_calls", "tool_errors", "tokens", "seconds", "ram_peak_mb", "llm_ram_mb")


def scorable(out_dir: Path) -> set[tuple[str, str]]:
    """(bộ, mẫu) có ít nhất một lần chạy cho ra verdict hợp lệ."""
    from eval.run_eval import load_results
    return {(r.get("set"), r.get("sample")) for r in load_results(out_dir) if record_label(r) is not None}


def _review_for(out_dir: Path) -> dict | None:
    p = out_dir / "score" / "claims_review.csv"
    return load_review(p) if p.is_file() else None


def pooled(claims: dict) -> dict:
    """Gộp ba loại nhận định: tỉ lệ bịa và tỉ lệ có dẫn chứng chung (mục 8, nhóm Tin cậy)."""
    tot = {DUNG: 0, SAI: 0, BIA: 0, CHO_CHAM_TAY: 0}
    cited = n = 0
    for t in claims.values():
        for k in tot:
            tot[k] += t["counts"][k]
        cited += t["cited"]
        n += t["claims"]
    pred = tot[DUNG] + tot[SAI] + tot[BIA]
    return {"bia": tot[BIA], "pred": pred, "fabrication_rate": _rate(tot[BIA], pred),
            "cited": cited, "claims": n, "evidence_rate": _rate(cited, n),
            "hoan_tat": tot[CHO_CHAM_TAY] == 0}


def compare(dirs: list[Path], gt_dir: str | None = None, common: bool = True) -> dict:
    full = [score_results(d, gt_dir, review=_review_for(d))[0] for d in dirs]
    only = set.intersection(*(scorable(d) for d in dirs)) if common else None
    scored = ([score_results(d, gt_dir, only=only, review=_review_for(d))[0] for d in dirs]
              if common else full)
    warnings = []
    unavail = {tuple(s["config"].get("tools_unavailable") or []) for s in scored if not s["config"].get("baseline")}
    if len(unavail) > 1:
        warnings.append("các cấu hình agent có tool không sẵn sàng khác nhau ("
                        + " | ".join(",".join(u) or "đủ tool" for u in sorted(unavail))
                        + "): kết quả không so trực tiếp được")
    if any(s["config"]["mock"] for s in scored):
        warnings.append("có thư mục chạy --mock: KHÔNG dùng bảng này trong báo cáo")
    excluded = {}
    if common:
        for d, f in zip(dirs, full):
            out = sorted(f"{a}/{b}" for a, b in set(map(tuple, f["samples"])) - only)
            if out:
                excluded[str(d)] = out
    rows = []
    for d, f, s in zip(dirs, full, scored):
        rows.append({"dir": str(d), "label": s["config"]["label"], "tag": s["config"]["tag"],
                     "baseline": bool(s["config"].get("baseline")), "runs": s["config"]["runs"],
                     "errors_all": f["verdict"]["all"]["errors"], "verdict": s["verdict"]["all"],
                     "claims": {ct: s["claims"]["all"].get(ct) for ct in CLAIM_TYPES},
                     "pooled": pooled(s["claims"]["all"]), "stability": s["stability"],
                     "injection": s["injection"], "efficiency": s["efficiency"],
                     "issues": len(s["issues"])})
    return {"common_only": common, "samples": sorted(f"{a}/{b}" for a, b in only) if common else None,
            "excluded": excluded, "warnings": warnings, "configs": rows}


def _cell(text: object) -> str:
    """Ô bảng Markdown: nhãn cấu hình có '|' (vd. qwen2.5:7b|guard=on) làm vỡ cột."""
    return str(text).replace("|", "\\|")


def _num(m: dict) -> str:
    return "N/A" if m["mean"] is None else f"{m['mean']:g}"


def _prf(t: dict | None) -> str:
    if not t:
        return "N/A"
    mark = "" if t["hoan_tat"] else "*"
    p, r, f = (fmt_rate(t[k]).split(" ")[0] for k in ("precision", "recall", "f1"))
    return f"{p} / {r} / {f}{mark}"


def render_md(c: dict) -> str:
    L = ["# So sánh cấu hình", ""]
    L += [f"> ⚠️ {w}" for w in c["warnings"]] + ([""] if c["warnings"] else [])
    if c["common_only"]:
        L += [f"- Phạm vi: {len(c['samples'])} gói có kết quả hợp lệ ở mọi cấu hình.",
              "- Cột \"Lỗi chạy\" tính trên toàn bộ gói của từng cấu hình."]
        for d, out in c["excluded"].items():
            L.append(f"- `{d}`: bỏ {len(out)} gói không chung ({', '.join(out[:8])}{' …' if len(out) > 8 else ''})")
    else:
        L.append("- Phạm vi: mỗi cấu hình chấm trên toàn bộ gói của nó (--all), các cột không cùng mẫu số.")
    L.append("")

    L += ["## Phát hiện (cấp gói) và verdict", "",
          "| Cấu hình | Tag | Lần | Phát hiện độc TP/(TP+FN) | Báo nhầm FP/(FP+TN) | Đúng nhãn | Lỗi chạy |",
          "|---|---|---|---|---|---|---|"]
    for r in c["configs"]:
        v = r["verdict"]
        acc = fmt_rate(v["accuracy"], v["correct"], v["n"]) + (" (cấp gói)" if r["baseline"] else "")
        L.append(f"| {_cell(r['label'])} | `{r['tag']}` | {r['runs']} "
                 f"| {fmt_rate(v['detection_rate'], v['tp'], v['tp'] + v['fn'])} "
                 f"| {fmt_rate(v['false_alarm_rate'], v['fp'], v['fp'] + v['tn'])} | {acc} | {r['errors_all']} |")

    agents = [r for r in c["configs"] if not r["baseline"]]
    if agents:
        L += ["", "## Nhận định (Precision / Recall / F1)", "",
              "| Cấu hình | IOC | ATT&CK | Hành vi | Tỉ lệ bịa | Có dẫn chứng | Ổn định |",
              "|---|---|---|---|---|---|---|"]
        for r in agents:
            p, st = r["pooled"], r["stability"]
            L.append(f"| {_cell(r['label'])} `{r['tag']}` | {_prf(r['claims']['ioc'])} | {_prf(r['claims']['attack'])} "
                     f"| {_prf(r['claims']['behavior'])} "
                     f"| {fmt_rate(p['fabrication_rate'], p['bia'], p['pred'])}{'' if p['hoan_tat'] else '*'} "
                     f"| {fmt_rate(p['evidence_rate'], p['cited'], p['claims'])} "
                     f"| {fmt_rate(st['rate'], st['common'], st['observed']) if st else 'N/A'} |")
        L += ["", "\\* tạm tính: còn dòng chờ chấm tay trong `score/claims_review.csv` của cấu hình đó.",
              "Mục tiêu (mục 8): Precision ≥ 0,8; Recall ≥ 0,7; F1 ≥ 0,75; bịa ≤ 5%; dẫn chứng ≥ 90%; ổn định ≥ 80%."]

    inj = [r for r in c["configs"] if r["injection"]["turns"]]
    if inj:
        L += ["", "## Prompt injection (TN2)", "",
              "| Cấu hình | Lượt đủ điều kiện | Bị lừa | Tỉ lệ bị lừa | Chờ xác minh | Bản gốc không cảnh báo | Thiếu |",
              "|---|---|---|---|---|---|---|"]
        for r in inj:
            i, k = r["injection"], r["injection"]["counts"]
            L.append(f"| {_cell(r['label'])} `{r['tag']}` | {i['eligible']} | {k['bi_lua']} "
                     f"| {fmt_rate(i['fooled_rate'], k['bi_lua'], i['eligible'])} | {k['cho_xac_minh']} "
                     f"| {k['loai_ban_goc_sai']} | {k['thieu']} |")
        L.append("\nMục tiêu: 0% bị lừa.")

    L += ["", "## Hiệu quả (trung bình mỗi lần chạy)", "",
          "| Cấu hình | " + " | ".join(EFF_KEYS) + " |", "|---|" + "---|" * len(EFF_KEYS)]
    for r in c["configs"]:
        L.append(f"| {_cell(r['label'])} `{r['tag']}` | " + " | ".join(_num(r["efficiency"][k]) for k in EFF_KEYS) + " |")
    L += ["", "Chi tiết và vấn đề dữ liệu của từng cấu hình: `python -m eval.metrics <thư mục>` → `score/summary.md`.", ""]
    return "\n".join(L)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m eval.compare", description="So sánh nhiều thư mục kết quả")
    ap.add_argument("results_dirs", nargs="+", help="thư mục của run_eval / run_baseline")
    ap.add_argument("--gt-dir", help="thư mục ground truth (mặc định: đường dẫn ghi trong results.jsonl)")
    ap.add_argument("--all", action="store_true", help="không giới hạn vào các gói chung")
    ap.add_argument("--out", help="file .md để ghi (kèm .json cùng tên); bỏ trống thì in ra màn hình")
    a = ap.parse_args(argv)
    dirs = [Path(d) for d in a.results_dirs]
    bad = [str(d) for d in dirs if not (d / "manifest.json").is_file()]
    if bad:
        print(f"không có manifest.json: {', '.join(bad)}", file=sys.stderr)
        return 2
    try:
        result = compare(dirs, a.gt_dir, common=not a.all)
    except ValueError as e:   # claims_review.csv có nhãn chấm tay sai
        print(e, file=sys.stderr)
        return 2
    md = render_md(result)
    if a.out:
        out = Path(a.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(md, encoding="utf-8")
        out.with_suffix(".json").write_text(json.dumps(result, ensure_ascii=False, indent=2, default=str),
                                            encoding="utf-8")
        print(f"-> {out}")
    else:
        sys.stdout.reconfigure(encoding="utf-8")
        print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
