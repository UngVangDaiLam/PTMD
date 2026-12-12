"""Đánh giá RIÊNG 2 tool `ml_classify` và `fuzzy_similarity` trên tập eval (không cần LLM).

    python -m scripts.eval_ml_fuzzy --password infected
    python -m scripts.eval_ml_fuzzy --sets malicious --limit 3 --password infected

Mô hình (ml/model.joblib) và chỉ mục fuzzy (data/fuzzy_index.json) dựng từ data/train, nên số đo
trên data/malicious + data/benign là số trên mẫu CHƯA THẤY khi huấn luyện, đáng tin hơn
cross-validation của ml.train (CV lẫn biến thể cùng họ giữa các fold).

- Nhãn đúng của mẫu độc lấy từ data/malicious_list.csv (cột family, behavior_type; nguồn OSV + DataDog);
  gói sạch có nhãn `benign`.
- CHỈ chạy trong VM (đòi CMP198_SANDBOX=1). Chỉ giải nén an toàn rồi đọc file, không chạy gì của mẫu.
- Kết quả chỉ gồm tên mẫu, nhãn, điểm; KHÔNG chép mã của mẫu.

Chỉ số:
- ML: độ chính xác loại hành vi (mọi mẫu), recall "độc" (mẫu độc bị đoán khác benign),
  FPR (gói sạch bị đoán khác benign), ma trận nhầm lẫn.
- Fuzzy: mẫu độc có khớp nào không, khớp đầu tiên có đúng họ không; gói sạch có khớp nào (báo nhầm).
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import time
from collections import Counter
from datetime import datetime
from pathlib import Path

from tools import fuzzy, ml_classify
from tools.samples import iter_samples, open_sample

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def load_truth(list_csv: Path) -> dict[str, tuple[str, str]]:
    """sample_id -> (họ, loại hành vi) của mọi mẫu trong malicious_list.csv."""
    with open(list_csv, encoding="utf-8") as f:
        return {r["sample_id"]: (r.get("family", ""), r.get("behavior_type", "")) for r in csv.DictReader(f)}


def eval_one(root: Path, model: Path | None = None, index: Path | None = None) -> dict:
    ml_in: dict = {"path": str(root)}
    fz_in: dict = {"path": str(root)}
    if model:
        ml_in["_model_path"] = str(model)
    if index:
        fz_in["_index"] = str(index)
    ml = ml_classify.run(ml_in)
    fz = fuzzy.run(fz_in)
    matches = fz.get("matches") or []
    return {
        "ml_pred": ml.get("prediction"), "ml_p": ml.get("probability"), "ml_error": ml.get("error"),
        "fz_families": fz.get("families_matched") or [],
        "fz_top": ({k: matches[0].get(k) for k in ("family", "match_sample", "ssdeep_score", "tlsh_distance", "exact")}
                   if matches else None),
        "fz_error": fz.get("error") or fz.get("note"),
    }


def run_all(sets: list[str], data_dir: Path, truth: dict, password: bytes | None,
            model: Path | None = None, index: Path | None = None, limit: int | None = None, log=print) -> list[dict]:
    rows: list[dict] = []
    for s in sets:
        samples = list(iter_samples(data_dir / s))[: limit or None]
        for i, (sid, p) in enumerate(samples, 1):
            t0 = time.perf_counter()
            fam, beh = truth.get(sid, ("", "")) if s == "malicious" else ("", "benign")
            row: dict = {"set": s, "sample": sid, "true_family": fam, "true_behavior": beh or "?"}
            try:
                with open_sample(p, password) as root:
                    row.update(eval_one(root, model, index))
            except Exception as e:  # mẫu hỏng: ghi lại rồi chạy tiếp
                row.update({"extract_error": f"{type(e).__name__}: {e}", "ml_pred": None,
                            "fz_families": [], "fz_top": None})
            row["seconds"] = round(time.perf_counter() - t0, 1)
            rows.append(row)
            log(f"[{s} {i}/{len(samples)}] {sid}: ML={row.get('ml_pred')} fuzzy={row['fz_families'] or '-'}")
    return rows


def summarize(rows: list[dict]) -> dict:
    mal = [r for r in rows if r["set"] == "malicious" and r.get("ml_pred")]
    ben = [r for r in rows if r["set"] == "benign" and r.get("ml_pred")]
    scored = mal + ben
    s: dict = {
        "n_malicious": len(mal), "n_benign": len(ben),
        "ml_errors": sum(1 for r in rows if not r.get("ml_pred")),
        "ml_behavior_acc": round(sum(r["ml_pred"] == r["true_behavior"] for r in scored) / len(scored), 3) if scored else None,
        "ml_mal_recall": round(sum(r["ml_pred"] != "benign" for r in mal) / len(mal), 3) if mal else None,
        "ml_benign_fpr": round(sum(r["ml_pred"] != "benign" for r in ben) / len(ben), 3) if ben else None,
        "ml_confusion": {f"{a} -> {b}": n for (a, b), n in
                         sorted(Counter((r["true_behavior"], r["ml_pred"]) for r in scored).items())},
    }
    fmal = [r for r in rows if r["set"] == "malicious"]
    fben = [r for r in rows if r["set"] == "benign"]
    if fmal:
        s["fz_mal_any_match"] = round(sum(bool(r["fz_families"]) for r in fmal) / len(fmal), 3)
        s["fz_mal_top_family_correct"] = round(
            sum(bool(r["fz_top"]) and r["fz_top"].get("family") == r["true_family"] for r in fmal) / len(fmal), 3)
    if fben:
        s["fz_benign_fpr"] = round(sum(bool(r["fz_families"]) for r in fben) / len(fben), 3)
    return s


def write_outputs(rows: list[dict], summary: dict, out_dir: Path) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    js = out_dir / "mlfuzzy.jsonl"
    with open(js, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    pct = lambda x: "—" if x is None else f"{x * 100:.0f}%"  # noqa: E731
    L = [f"# Đánh giá ml_classify + fuzzy_similarity trên tập eval ({datetime.now():%d/%m/%Y %H:%M})", "",
         f"- Mẫu độc: {summary['n_malicious']}, gói sạch: {summary['n_benign']}, ML lỗi: {summary['ml_errors']}",
         f"- **ML**: đúng loại hành vi {pct(summary['ml_behavior_acc'])}, recall độc {pct(summary['ml_mal_recall'])}, "
         f"FPR gói sạch {pct(summary['ml_benign_fpr'])}",
         f"- **Fuzzy**: mẫu độc có khớp {pct(summary.get('fz_mal_any_match'))}, khớp đầu đúng họ "
         f"{pct(summary.get('fz_mal_top_family_correct'))}, gói sạch bị khớp {pct(summary.get('fz_benign_fpr'))}",
         "", "Mô hình và chỉ mục dựng từ data/train; bảng chỉ có tên mẫu, nhãn, điểm, không chép mã của mẫu.", "",
         "## Ma trận nhầm lẫn ML (thật -> đoán)", ""]
    L += [f"- {k}: {v}" for k, v in summary["ml_confusion"].items()] + [""]
    L += ["## Từng mẫu", "", "| Bộ | Mẫu | Họ thật | Loại thật | ML đoán (p) | Fuzzy: họ khớp đầu (mẫu, ssdeep, TLSH) |",
          "|---|---|---|---|---|---|"]
    for r in rows:
        ml = f"{r.get('ml_pred') or 'lỗi'}" + (f" ({r['ml_p']})" if r.get("ml_p") is not None else "")
        ok = "" if r.get("ml_pred") is None else (" ✓" if r["ml_pred"] == r["true_behavior"] else " ✗")
        t = r.get("fz_top")
        fz = f"{t['family']} ({t['match_sample']}, {t['ssdeep_score']}, {t['tlsh_distance']})" if t else "—"
        L.append(f"| {r['set']} | {r['sample']} | {r['true_family'] or '—'} | {r['true_behavior']} | {ml}{ok} | {fz} |")
    md = out_dir / "mlfuzzy.md"
    md.write_text("\n".join(L) + "\n", encoding="utf-8")
    (out_dir / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8")
    return js, md


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m scripts.eval_ml_fuzzy")
    ap.add_argument("--sets", nargs="+", default=["malicious", "benign"], choices=["malicious", "benign"])
    ap.add_argument("--data", default=str(PROJECT_ROOT / "data"))
    ap.add_argument("--list", default=str(PROJECT_ROOT / "data" / "malicious_list.csv"))
    ap.add_argument("--password", help="mật khẩu zip của bộ mẫu (vd. infected)")
    ap.add_argument("--limit", type=int, help="chỉ chạy N mẫu đầu mỗi bộ (để thử)")
    ap.add_argument("--out", help="thư mục kết quả (mặc định eval/results/<timestamp>_mlfuzzy)")
    a = ap.parse_args(argv)

    if os.environ.get("CMP198_SANDBOX") != "1":
        print("Từ chối chạy: chưa đặt CMP198_SANDBOX=1. Chỉ đọc mẫu trong VM cô lập.", file=sys.stderr)
        return 3
    out = Path(a.out) if a.out else PROJECT_ROOT / "eval" / "results" / f"{datetime.now():%Y%m%d_%H%M%S}_mlfuzzy"
    rows = run_all(a.sets, Path(a.data), load_truth(Path(a.list)), a.password.encode() if a.password else None,
                   limit=a.limit)
    if not rows:
        print("Không có mẫu nào trong các bộ đã chọn.", file=sys.stderr)
        return 1
    summary = summarize(rows)
    for p in write_outputs(rows, summary, out):
        print(f"đã ghi {p}")
    print(json.dumps({k: v for k, v in summary.items() if k != "ml_confusion"}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
