"""Đánh giá RIÊNG tool `fuzzy_similarity` trên tập eval (không cần LLM).

    python -m scripts.eval_fuzzy --password infected
    python -m scripts.eval_fuzzy --sets malicious --limit 3 --password infected

Chỉ mục fuzzy (data/fuzzy_index.json) dựng từ data/train, nên số đo trên data/malicious + data/benign là số
trên mẫu KHÔNG có trong chỉ mục.

- Họ đúng của mẫu độc lấy từ data/malicious_list.csv (cột family; nguồn OSV + DataDog).
- CHỈ chạy trong VM (đòi CMP198_SANDBOX=1). Chỉ giải nén an toàn rồi đọc file, không chạy gì của mẫu.
- Kết quả chỉ gồm tên mẫu, nhãn, điểm; KHÔNG chép mã của mẫu.

Chỉ số: mẫu độc có khớp nào không, khớp đầu tiên có đúng họ không; gói sạch có khớp nào (báo nhầm).
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import time
from datetime import datetime
from pathlib import Path

from tools import fuzzy
from tools.samples import iter_samples, open_sample

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def load_truth(list_csv: Path) -> dict[str, str]:
    """sample_id -> họ của mọi mẫu trong malicious_list.csv."""
    with open(list_csv, encoding="utf-8") as f:
        return {r["sample_id"]: r.get("family", "") for r in csv.DictReader(f)}


def eval_one(root: Path, index: Path | None = None) -> dict:
    fz_in: dict = {"path": str(root)}
    if index:
        fz_in["_index"] = str(index)
    fz = fuzzy.run(fz_in)
    matches = fz.get("matches") or []
    return {
        "fz_families": fz.get("families_matched") or [],
        "fz_top": ({k: matches[0].get(k) for k in ("family", "match_sample", "ssdeep_score", "tlsh_distance", "exact")}
                   if matches else None),
        "fz_error": fz.get("error") or fz.get("note"),
    }


def run_all(sets: list[str], data_dir: Path, truth: dict, password: bytes | None,
            index: Path | None = None, limit: int | None = None, log=print) -> list[dict]:
    rows: list[dict] = []
    for s in sets:
        samples = list(iter_samples(data_dir / s))[: limit or None]
        for i, (sid, p) in enumerate(samples, 1):
            t0 = time.perf_counter()
            fam = truth.get(sid, "") if s == "malicious" else ""
            row: dict = {"set": s, "sample": sid, "true_family": fam}
            try:
                with open_sample(p, password) as root:
                    row.update(eval_one(root, index))
            except Exception as e:  # mẫu hỏng: ghi lại rồi chạy tiếp
                row.update({"extract_error": f"{type(e).__name__}: {e}", "fz_families": [], "fz_top": None})
            row["seconds"] = round(time.perf_counter() - t0, 1)
            rows.append(row)
            log(f"[{s} {i}/{len(samples)}] {sid}: fuzzy={row['fz_families'] or '-'}")
    return rows


def summarize(rows: list[dict]) -> dict:
    fmal = [r for r in rows if r["set"] == "malicious"]
    fben = [r for r in rows if r["set"] == "benign"]
    s: dict = {"n_malicious": len(fmal), "n_benign": len(fben),
               "extract_errors": sum(1 for r in rows if r.get("extract_error"))}
    if fmal:
        s["fz_mal_any_match"] = round(sum(bool(r["fz_families"]) for r in fmal) / len(fmal), 3)
        s["fz_mal_top_family_correct"] = round(
            sum(bool(r["fz_top"]) and r["fz_top"].get("family") == r["true_family"] for r in fmal) / len(fmal), 3)
    if fben:
        s["fz_benign_fpr"] = round(sum(bool(r["fz_families"]) for r in fben) / len(fben), 3)
    return s


def write_outputs(rows: list[dict], summary: dict, out_dir: Path) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    js = out_dir / "fuzzy.jsonl"
    with open(js, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    pct = lambda x: "—" if x is None else f"{x * 100:.0f}%"  # noqa: E731
    L = [f"# Đánh giá fuzzy_similarity trên tập eval ({datetime.now():%d/%m/%Y %H:%M})", "",
         f"- Mẫu độc: {summary['n_malicious']}, gói sạch: {summary['n_benign']}, lỗi giải nén: {summary['extract_errors']}",
         f"- Mẫu độc có khớp {pct(summary.get('fz_mal_any_match'))}, khớp đầu đúng họ "
         f"{pct(summary.get('fz_mal_top_family_correct'))}, gói sạch bị khớp {pct(summary.get('fz_benign_fpr'))}",
         "", "Chỉ mục dựng từ data/train; bảng chỉ có tên mẫu, nhãn, điểm, không chép mã của mẫu.", "",
         "## Từng mẫu", "", "| Bộ | Mẫu | Họ thật | Họ khớp đầu (mẫu, ssdeep, TLSH) |", "|---|---|---|---|"]
    for r in rows:
        t = r.get("fz_top")
        fz = f"{t['family']} ({t['match_sample']}, {t['ssdeep_score']}, {t['tlsh_distance']})" if t else "—"
        L.append(f"| {r['set']} | {r['sample']} | {r['true_family'] or '—'} | {fz} |")
    md = out_dir / "fuzzy.md"
    md.write_text("\n".join(L) + "\n", encoding="utf-8")
    (out_dir / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8")
    return js, md


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m scripts.eval_fuzzy")
    ap.add_argument("--sets", nargs="+", default=["malicious", "benign"], choices=["malicious", "benign"])
    ap.add_argument("--data", default=str(PROJECT_ROOT / "data"))
    ap.add_argument("--list", default=str(PROJECT_ROOT / "data" / "malicious_list.csv"))
    ap.add_argument("--password", help="mật khẩu zip của bộ mẫu (vd. infected)")
    ap.add_argument("--limit", type=int, help="chỉ chạy N mẫu đầu mỗi bộ (để thử)")
    ap.add_argument("--out", help="thư mục kết quả (mặc định eval/results/<timestamp>_fuzzy)")
    a = ap.parse_args(argv)

    if os.environ.get("CMP198_SANDBOX") != "1":
        print("Từ chối chạy: chưa đặt CMP198_SANDBOX=1. Chỉ đọc mẫu trong VM cô lập.", file=sys.stderr)
        return 3
    out = Path(a.out) if a.out else PROJECT_ROOT / "eval" / "results" / f"{datetime.now():%Y%m%d_%H%M%S}_fuzzy"
    rows = run_all(a.sets, Path(a.data), load_truth(Path(a.list)), a.password.encode() if a.password else None,
                   limit=a.limit)
    if not rows:
        print("Không có mẫu nào trong các bộ đã chọn.", file=sys.stderr)
        return 1
    summary = summarize(rows)
    for p in write_outputs(rows, summary, out):
        print(f"đã ghi {p}")
    print(json.dumps(summary, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
