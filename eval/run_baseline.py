"""TN1, phương án A: chỉ chạy GuardDog trên cùng bộ mẫu với agent (eval/experiment_plan.md).

    python -m eval.run_baseline                             # mặc định bộ malicious + benign
    python -m eval.run_baseline --sets malicious benign --tag guarddog --limit 3

Đây là BASELINE để so với agent (phương án B, `eval.run_eval`), không thay agent.
Quy ước của Lâm: quét thành công và có ít nhất một rule bị kích hoạt -> đánh dấu gói (`flagged=true`);
quét thành công, không có rule -> không đánh dấu (`flagged=false`); quét lỗi -> `flagged=null`, `ok=false`.
GuardDog cho kết quả cố định nên mặc định chạy 1 lần.

AN TOÀN (CLAUDE.md mục 2): chỉ chạy trong VM (CMP198_SANDBOX=1); giải nén an toàn bằng
`tools.samples.open_sample` rồi để GuardDog đọc file, không cài hay chạy gì của mẫu. Kết quả chỉ
gồm tên rule và file:dòng, không chép mã của mẫu.

## Định dạng đầu ra (cùng kiểu với run_eval để ghép bảng), thư mục `<out>/<timestamp>_<tag>/`

`manifest.json`:
    {"format": 1, "baseline": "guarddog_only", "tag", "created_at", "finished_at", "runs": 1, "sets", "data",
     "guarddog_version", "git_commit", "samples": [{"sample", "set", "file", "sha256", "ground_truth",
     "pair_id", "variant"}]}

`results.jsonl`, mỗi dòng một mẫu:
    {"format": 1, "baseline": "guarddog_only", "run": 1, "set", "sample", "file", "sha256", "ground_truth",
     "pair_id", "variant", "ok": true, "error": null, "flagged": true|false|null, "seconds": 3.2,
     "guarddog": {"issues": 2, "rules": [{"rule", "count", "at": ["file:dòng", ...]}]}}
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

from eval.run_eval import FORMAT_VERSION, PROJECT_ROOT, SETS, Sample, _git_commit, _load_config, _rel, discover

BASELINE = "guarddog_only"


def _locations(findings: list[dict], n: int = 3) -> list[str]:
    return [f"{f['file']}:{f.get('line', 0)}" for f in findings[:n] if f.get("file")]


def guarddog_scan(root: Path, tool_cfg: dict) -> dict:
    from tools import guarddog_tool
    return guarddog_tool.run({"path": str(root), **tool_cfg})


def scan_sample(path: Path, password: bytes | None, scan: Callable[[Path], dict]) -> dict:
    """Giải nén an toàn rồi quét; trả phần kết quả theo quy ước TN1."""
    from tools.samples import open_sample
    try:
        with open_sample(path, password) as root:
            out = scan(root)
    except Exception as e:   # mẫu hỏng / giải nén bị chặn: ghi lỗi, không tính là "không đánh dấu"
        return {"ok": False, "error": f"giải nén: {type(e).__name__}: {e}", "flagged": None, "guarddog": None}
    if "error" in out:
        return {"ok": False, "error": f"guarddog: {out['error']}", "flagged": None, "guarddog": None}
    rules = [{"rule": r.get("rule", ""), "count": r.get("count", 1), "at": _locations(r.get("findings", []))}
             for r in out.get("triggered_rules", [])]
    return {"ok": True, "error": None, "flagged": bool(rules),
            "guarddog": {"issues": out.get("issues", len(rules)), "rules": rules}}


def run_baseline(samples: list[Sample], out_dir: Path, scan: Callable[[Path], dict], manifest: dict,
                 password: bytes | None = None, progress: Callable[[str], None] = print) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    rpath = out_dir / "results.jsonl"
    if rpath.exists() and rpath.stat().st_size:
        raise FileExistsError(f"{rpath} đã có dữ liệu; dùng thư mục khác")
    mpath = out_dir / "manifest.json"
    manifest = {**manifest, "format": FORMAT_VERSION, "baseline": BASELINE, "runs": 1,
                "samples": [asdict(s) for s in samples], "finished_at": None}
    mpath.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    with open(rpath, "w", encoding="utf-8") as fh:
        for i, s in enumerate(samples, 1):
            t0 = time.perf_counter()
            p = Path(s.file) if Path(s.file).is_absolute() else PROJECT_ROOT / s.file
            rec = {"format": FORMAT_VERSION, "baseline": BASELINE, "run": 1, "set": s.set, "sample": s.sample,
                   "file": s.file, "sha256": s.sha256, "ground_truth": s.ground_truth,
                   "pair_id": s.pair_id, "variant": s.variant}
            rec.update(scan_sample(p, password, scan))
            rec["seconds"] = round(time.perf_counter() - t0, 2)
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
            fh.flush()
            status = "LỖI" if rec["flagged"] is None else ("đánh dấu" if rec["flagged"] else "không đánh dấu")
            progress(f"[{i}/{len(samples)}] {s.set}/{s.sample}: {status} ({rec['seconds']}s)")
    manifest["finished_at"] = datetime.now().isoformat(timespec="seconds")
    mpath.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    return out_dir


def summarize(results: list[dict]) -> dict:
    """Đếm nhanh theo bộ. TP/FN/FP/TN và tỉ lệ tính ở eval/metrics.py (phần của Lâm)."""
    out: dict[str, Counter] = {}
    for r in results:
        key = "loi" if r["flagged"] is None else ("danh_dau" if r["flagged"] else "khong_danh_dau")
        out.setdefault(r["set"], Counter())[key] += 1
    return {k: dict(v) for k, v in out.items()}


def _guarddog_version() -> str | None:
    from tools.guarddog_tool import find_exe
    exe = find_exe("guarddog")
    if not exe:
        return None
    try:
        r = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=60)
        return (r.stdout or r.stderr).strip().splitlines()[-1] if (r.stdout or r.stderr).strip() else None
    except (OSError, subprocess.SubprocessError):
        return None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m eval.run_baseline")
    ap.add_argument("--sets", nargs="+", choices=SETS, default=["malicious", "benign"])
    ap.add_argument("--data", help="thư mục chứa malicious/, benign/ (mặc định paths.data), vd. data/mo-rong")
    ap.add_argument("--samples", nargs="+", help="chỉ chạy các id mẫu này")
    ap.add_argument("--limit", type=int, help="tối đa N mẫu mỗi bộ (để thử nhanh)")
    ap.add_argument("--config", default="config.yaml")
    ap.add_argument("--password", help="mật khẩu zip mẫu (mặc định extract.sample_zip_password)")
    ap.add_argument("--tag", default="guarddog")
    ap.add_argument("--out", default="eval/results")
    a = ap.parse_args(argv)

    if os.environ.get("CMP198_SANDBOX") != "1":
        print("Từ chối chạy: chưa đặt CMP198_SANDBOX=1. Quét mẫu chỉ chạy trong VM cô lập.", file=sys.stderr)
        return 3

    cfg = _load_config(a.config)
    paths = cfg.get("paths", {})
    data_dir = PROJECT_ROOT / (a.data or paths.get("data", "data"))
    gt_dir = PROJECT_ROOT / paths.get("ground_truth", "data/ground_truth")
    samples, warnings = discover(data_dir, gt_dir, a.sets, set(a.samples) if a.samples else None, a.limit)
    for w in warnings:
        print(f"cảnh báo: {w}", file=sys.stderr)
    if not samples:
        print(f"không có mẫu nào trong data/{{{','.join(a.sets)}}}", file=sys.stderr)
        return 2

    from tools.registry import tool_config_from
    tool_cfg = tool_config_from(cfg).get("guarddog_scan", {})
    pw = a.password or cfg.get("extract", {}).get("sample_zip_password")
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_dir = Path(a.out) / (f"{ts}_{a.tag}" if a.tag else ts)
    manifest = {"tag": a.tag, "created_at": datetime.now().isoformat(timespec="seconds"), "sets": a.sets,
                "data": _rel(data_dir),
                "guarddog_version": _guarddog_version(), "git_commit": _git_commit()}
    print(f"{len(samples)} mẫu, chỉ GuardDog -> {out_dir}")
    run_baseline(samples, out_dir, lambda root: guarddog_scan(root, tool_cfg), manifest,
                 str(pw).encode() if pw else None)
    from eval.run_eval import load_results
    print(json.dumps(summarize(load_results(out_dir)), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
