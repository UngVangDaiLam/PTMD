"""Sinh ground truth TỐI THIỂU (họ + loại hành vi) cho mẫu độc từ data/malicious_list.csv.

    python -m scripts.make_train_gt                                  # split train -> data/train/ground_truth
    python -m scripts.make_train_gt --split reserve --out data/reserve/ground_truth
    python -m scripts.make_train_gt --force                          # ghi đè file đã có

Dùng cho `ml.train` (nhãn = family.behavior_type) và `tools.fuzzy build` (nhãn = family.name). Chỉ đọc
CSV (nguồn: OSV + DataDog), KHÔNG mở mẫu. Đáp án đầy đủ (IOC, ATT&CK, hành vi có bằng chứng) cho tập
`eval` vẫn do nhóm tự lập; vì vậy mặc định không ghi đè file đã có.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

BEHAVIORS = {"stealer", "downloader_dropper", "reverse_shell", "cryptominer", "dependency_confusion_beacon", "other"}


def ground_truth(row: dict) -> dict:
    beh = row.get("behavior_type", "")
    return {
        "package": {"name": row.get("package", ""), "version": row.get("version", "")},
        "verdict": {"label": "malicious", "confidence": "high"},
        "family": {"name": row.get("family", ""), "behavior_type": beh if beh in BEHAVIORS else "other",
                   "confidence": "medium", "sources": ["osv", "datadog"]},
        "behaviors": [{"description": row["mo_ta"]}] if row.get("mo_ta") else [],
        "iocs": [],
        "attack": [],
        "unknowns": ["Đáp án tối thiểu sinh từ malicious_list.csv: chưa có IOC, ATT&CK, bằng chứng"],
        "source": {"datadog_sample": row.get("sample_id", ""), "osv": row.get("osv", "").split(),
                   "campaign": row.get("campaign", "")},
    }


def make(list_csv: Path, splits: set[str], out_dir: Path, force: bool = False) -> tuple[int, int]:
    """Trả (số file ghi, số file bỏ qua vì đã có)."""
    with open(list_csv, encoding="utf-8") as f:
        rows = [r for r in csv.DictReader(f) if r.get("split") in splits]
    out_dir.mkdir(parents=True, exist_ok=True)
    wrote = skipped = 0
    for r in rows:
        sid = r["sample_id"]
        if not sid or "/" in sid or "\\" in sid or sid.startswith("."):
            raise ValueError(f"sample_id không hợp lệ: {sid!r}")
        p = out_dir / f"{sid}.json"
        if p.exists() and not force:
            skipped += 1
            continue
        p.write_text(json.dumps(ground_truth(r), ensure_ascii=False, indent=1), encoding="utf-8")
        wrote += 1
    return wrote, skipped


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m scripts.make_train_gt")
    ap.add_argument("--list", type=Path, default=Path("data/malicious_list.csv"))
    ap.add_argument("--split", nargs="+", default=["train"], choices=["train", "eval", "reserve"])
    ap.add_argument("--out", type=Path, default=Path("data/train/ground_truth"))
    ap.add_argument("--force", action="store_true", help="ghi đè file đã có")
    a = ap.parse_args(argv)
    wrote, skipped = make(a.list, set(a.split), a.out, a.force)
    print(f"đã ghi {wrote} file vào {a.out}, bỏ qua {skipped} file đã có")
    return 0


if __name__ == "__main__":
    sys.exit(main())
