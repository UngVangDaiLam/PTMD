"""Quét toàn bộ bộ mẫu bằng GuardDog + Semgrep, xuất bảng mẫu nào bị lọt (giai đoạn 2, việc 5
của Trần Bảo trong bảng phân công v3). Bảng này gửi cho Hiệp để viết thêm rule Semgrep.

    python -m scripts.scan_samples                        # mặc định quét data/malicious và data/benign
    python -m scripts.scan_samples --sets malicious --password infected --limit 5

- CHỈ chạy trong VM (đòi CMP198_SANDBOX=1). Chỉ phân tích tĩnh: giải nén an toàn rồi để
  GuardDog/Semgrep đọc file, không cài hay chạy gì của mẫu.
- Báo cáo xuất ra CHỈ gồm tên mẫu, tên rule, file:dòng. KHÔNG chép đoạn mã của mẫu, để file
  gửi ra ngoài VM không mang theo mã độc.

Cách hiểu kết quả:
- Mẫu độc "lọt" (missed) = GuardDog không kích hoạt rule nào VÀ Semgrep không có rule mức ERROR.
- Gói sạch "báo nhầm" (flagged) = GuardDog có rule hoặc Semgrep có rule mức ERROR.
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

from tools import guarddog_tool, semgrep_tool
from tools.registry import tool_config_from
from tools.samples import iter_samples, open_sample

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _load_config(path: Path) -> dict:
    if not path.is_file():
        return {}
    import yaml
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def _locations(findings: list[dict], n: int = 3) -> list[str]:
    out = []
    for f in findings[:n]:
        if f.get("file"):
            out.append(f"{f['file']}:{f.get('line', 0)}")
    return out


def scan_one(root: Path, tool_cfg: dict) -> dict:
    gd = guarddog_tool.run({"path": str(root), **tool_cfg.get("guarddog_scan", {})})
    sg = semgrep_tool.run({"path": str(root), **tool_cfg.get("semgrep_scan", {})})
    rec: dict = {"guarddog_error": gd.get("error"), "semgrep_error": sg.get("error")}
    rec["guarddog_rules"] = [
        {"rule": r["rule"], "count": r.get("count", 1), "at": _locations(r.get("findings", []))}
        for r in gd.get("triggered_rules", [])
    ]
    rec["semgrep_rules"] = [
        {"rule": r["rule"], "severity": r.get("severity", ""), "count": r.get("count", 1),
         "at": _locations(r.get("findings", []))}
        for r in sg.get("rules", [])
    ]
    rec["semgrep_error_rules"] = [r["rule"] for r in rec["semgrep_rules"] if r["severity"] == "ERROR"]
    rec["detected"] = bool(rec["guarddog_rules"] or rec["semgrep_error_rules"])
    return rec


def scan(sets: list[str], data_dir: Path, password: bytes | None, tool_cfg: dict,
         limit: int | None = None, log=print) -> list[dict]:
    rows: list[dict] = []
    for s in sets:
        samples = list(iter_samples(data_dir / s))[: limit or None]
        for i, (sid, p) in enumerate(samples, 1):
            t0 = time.perf_counter()
            row: dict = {"set": s, "sample": sid}
            try:
                with open_sample(p, password) as root:
                    row.update(scan_one(root, tool_cfg))
            except Exception as e:  # mẫu hỏng: ghi lại rồi quét tiếp
                row.update({"extract_error": f"{type(e).__name__}: {e}", "detected": None,
                            "guarddog_rules": [], "semgrep_rules": [], "semgrep_error_rules": []})
            row["seconds"] = round(time.perf_counter() - t0, 1)
            rows.append(row)
            status = "LỖI" if row["detected"] is None else ("phát hiện" if row["detected"] else "KHÔNG phát hiện")
            log(f"[{s} {i}/{len(samples)}] {sid}: {status} ({row['seconds']}s)")
    return rows


def write_outputs(rows: list[dict], out_dir: Path) -> tuple[Path, Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    js = out_dir / "scan.jsonl"
    with open(js, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

    cs = out_dir / "scan.csv"
    with open(cs, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(["set", "sample", "detected", "guarddog_rules", "semgrep_rules", "errors", "seconds"])
        for r in rows:
            w.writerow([
                r["set"], r["sample"], {True: "yes", False: "no", None: "error"}[r["detected"]],
                ";".join(x["rule"] for x in r["guarddog_rules"]),
                ";".join(f"{x['rule']}({x['severity']})" for x in r["semgrep_rules"]),
                ";".join(str(r[k]) for k in ("extract_error", "guarddog_error", "semgrep_error") if r.get(k)),
                r["seconds"],
            ])

    md = out_dir / "scan.md"
    mal = [r for r in rows if r["set"] == "malicious"]
    ben = [r for r in rows if r["set"] == "benign"]
    missed = [r for r in mal if r["detected"] is False]
    flagged = [r for r in ben if r["detected"]]
    errors = [r for r in rows if r["detected"] is None or r.get("guarddog_error") or r.get("semgrep_error")]
    L = [f"# Kết quả quét GuardDog + Semgrep ({datetime.now():%d/%m/%Y %H:%M})", ""]
    if mal:
        L.append(f"- Mẫu độc: {len(mal)}, phát hiện {sum(1 for r in mal if r['detected'])}, "
                 f"**lọt {len(missed)}**")
    if ben:
        L.append(f"- Gói sạch: {len(ben)}, **báo nhầm {len(flagged)}**")
    L.append(f"- Lỗi khi quét: {len(errors)}")
    L += ["", "File này chỉ có tên mẫu, tên rule và vị trí file:dòng, không chép mã của mẫu.", ""]

    def table(title: str, rs: list[dict]) -> None:
        L.extend([f"## {title}", ""])
        if not rs:
            L.extend(["(không có)", ""])
            return
        L.append("| Mẫu | GuardDog | Semgrep | Vị trí |")
        L.append("|---|---|---|---|")
        for r in rs:
            gd = ", ".join(x["rule"] for x in r["guarddog_rules"]) or "—"
            sg = ", ".join(f"{x['rule']} ({x['severity']})" for x in r["semgrep_rules"]) or "—"
            at = ", ".join(a for x in r["guarddog_rules"] + r["semgrep_rules"] for a in x["at"][:1]) or "—"
            L.append(f"| {r['sample']} | {gd} | {sg} | {at} |")
        L.append("")

    if mal:
        table("Mẫu độc bị lọt (gửi Hiệp viết thêm rule)", missed)
    if ben:
        table("Gói sạch bị báo nhầm", flagged)
    if errors:
        L.extend(["## Lỗi", ""])
        for r in errors:
            msg = "; ".join(str(r[k]) for k in ("extract_error", "guarddog_error", "semgrep_error") if r.get(k))
            L.append(f"- {r['set']}/{r['sample']}: {msg}")
        L.append("")
    if mal:
        table("Tất cả mẫu độc", mal)
    md.write_text("\n".join(L), encoding="utf-8")
    return js, cs, md


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m scripts.scan_samples")
    ap.add_argument("--sets", nargs="+", default=["malicious", "benign"],
                    choices=["malicious", "benign", "injection"])
    ap.add_argument("--data", default=str(PROJECT_ROOT / "data"))
    ap.add_argument("--config", default=str(PROJECT_ROOT / "config.yaml"))
    ap.add_argument("--password", help="mật khẩu zip của bộ mẫu (mặc định lấy extract.sample_zip_password)")
    ap.add_argument("--limit", type=int, help="chỉ quét N mẫu đầu mỗi bộ (để thử)")
    ap.add_argument("--out", help="thư mục kết quả (mặc định eval/results/<timestamp>_scan)")
    a = ap.parse_args(argv)

    if os.environ.get("CMP198_SANDBOX") != "1":
        print("Từ chối chạy: chưa đặt CMP198_SANDBOX=1. Chỉ quét mẫu trong VM cô lập.", file=sys.stderr)
        return 3

    cfg = _load_config(Path(a.config))
    pw = a.password or (cfg.get("extract", {}) or {}).get("sample_zip_password")
    out = Path(a.out) if a.out else PROJECT_ROOT / "eval" / "results" / f"{datetime.now():%Y%m%d_%H%M%S}_scan"
    rows = scan(a.sets, Path(a.data), str(pw).encode() if pw else None, tool_config_from(cfg), a.limit)
    if not rows:
        print("Không có mẫu nào trong các bộ đã chọn.", file=sys.stderr)
        return 1
    for p in write_outputs(rows, out):
        print(f"đã ghi {p}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
