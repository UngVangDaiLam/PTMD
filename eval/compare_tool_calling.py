"""So sánh tool calling gốc của Ollama (`native_tools`) với cách tự parse JSON (`json_parse`).

Chạy trên bộ gói sạch (hoặc trong VM cho bộ đầy đủ):
    python -m eval.compare_tool_calling --sets benign --runs 1 --model qwen2.5:7b
    python -m eval.compare_tool_calling --sets benign --limit 5 --model qwen2.5:3b
    python -m eval.compare_tool_calling --mock --sets benign --runs 1
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

from eval.run_eval import (
    PROJECT_ROOT,
    SETS,
    Sample,
    _git_commit,
    _load_config,
    build_agent,
    discover,
    load_results,
    run_eval,
)
from tools.samples import load_ground_truth


def compute_mode_stats(rows: list[dict], gt_map: dict[str, dict]) -> dict:
    """Tính các chỉ số so sánh cho một cấu hình (`json_parse` hoặc `native_tools`)."""
    ok = [r for r in rows if r.get("ok") and isinstance(r.get("report"), dict)]
    verdicts: Counter[str] = Counter()
    correct = 0
    with_gt = 0
    for r in ok:
        label = (r["report"].get("verdict") or {}).get("label", "unknown")
        verdicts[label] += 1
        gt = gt_map.get(r["sample"])
        gt_label = ((gt or {}).get("verdict") or {}).get("label")
        if gt_label:
            with_gt += 1
            if label == gt_label:
                correct += 1

    def mean(key: str) -> float | None:
        vals = [r["report"]["stats"].get(key) for r in ok]
        vals = [v for v in vals if isinstance(v, (int, float))]
        return round(sum(vals) / len(vals), 2) if vals else None

    def total_stat(key: str) -> int:
        return sum(int(r["report"]["stats"].get(key) or 0) for r in ok)

    return {
        "total": len(rows),
        "ok": len(ok),
        "errors": len(rows) - len(ok),
        "verdicts": dict(verdicts),
        "correct_verdicts": correct,
        "with_ground_truth": with_gt,
        "format_errors_total": total_stat("format_errors"),
        "final_retries_total": total_stat("final_retries"),
        "verdict_missing_total": sum(1 for r in ok if r["report"]["stats"].get("verdict_missing")),
        "mean": {
            "steps": mean("steps"),
            "tool_calls": mean("tool_calls"),
            "tool_errors": mean("tool_errors"),
            "tokens": mean("tokens"),
            "seconds": mean("seconds"),
            "ram_peak_mb": mean("ram_peak_mb"),
            "llm_ram_mb": mean("llm_ram_mb"),
            "llm_vram_mb": mean("llm_vram_mb"),
        },
    }


def format_comparison_md(summary: dict, json_rows: list[dict], native_rows: list[dict],
                         gt_map: dict[str, dict]) -> str:
    """Xuất bảng Markdown so sánh giữa `json_parse` và `native_tools`."""
    jp = summary["modes"]["json_parse"]
    nt = summary["modes"]["native_tools"]

    def fmt_acc(m: dict) -> str:
        return f"{m['correct_verdicts']}/{m['with_ground_truth']}" if m["with_ground_truth"] else "-"

    def v(m: dict, k: str) -> str:
        val = m["mean"].get(k)
        return str(val) if val is not None else "-"

    lines = [
        f"# So sánh Tool Calling: Tự parse JSON vs Native Ollama (`{summary.get('model')}`)",
        "",
        f"- **Thời điểm:** {summary.get('created_at')}",
        f"- **Bộ mẫu:** {', '.join(summary.get('sets', []))} ({summary.get('sample_count')} mẫu x {summary.get('runs')} lần)",
        "",
        "| Chỉ số | Tự parse JSON (`json_parse`) | Tool calling gốc (`native_tools`) |",
        "|---|---:|---:|",
        f"| Kết luận đúng ground truth | {fmt_acc(jp)} | {fmt_acc(nt)} |",
        f"| Phân bố verdict | {json.dumps(jp['verdicts'], ensure_ascii=False)} | {json.dumps(nt['verdicts'], ensure_ascii=False)} |",
        f"| Tổng `format_errors` | {jp['format_errors_total']} | {nt['format_errors_total']} |",
        f"| Số lần `verdict_missing` | {jp['verdict_missing_total']} | {nt['verdict_missing_total']} |",
        f"| Số lần `final_retries` | {jp['final_retries_total']} | {nt['final_retries_total']} |",
        f"| Số bước TB (`steps`) | {v(jp, 'steps')} | {v(nt, 'steps')} |",
        f"| Gọi tool TB (`tool_calls`) | {v(jp, 'tool_calls')} | {v(nt, 'tool_calls')} |",
        f"| Lỗi tool TB (`tool_errors`) | {v(jp, 'tool_errors')} | {v(nt, 'tool_errors')} |",
        f"| Token TB (`tokens`) | {v(jp, 'tokens')} | {v(nt, 'tokens')} |",
        f"| Thời gian TB (`seconds`) | {v(jp, 'seconds')} | {v(nt, 'seconds')} |",
        f"| RAM Python TB (`ram_peak_mb`) | {v(jp, 'ram_peak_mb')} | {v(nt, 'ram_peak_mb')} |",
        f"| LLM RAM TB (`llm_ram_mb`) | {v(jp, 'llm_ram_mb')} | {v(nt, 'llm_ram_mb')} |",
        f"| LLM VRAM TB (`llm_vram_mb`) | {v(jp, 'llm_vram_mb')} | {v(nt, 'llm_vram_mb')} |",
        "",
        "## Chi tiết từng mẫu",
        "",
        "| Mẫu | Đáp án | `json_parse` | `native_tools` | Lỗi format (JSON / Native) | Thời gian s (JSON / Native) |",
        "|---|---|---|---|---|---|",
    ]
    by_key_nt = {(r["run"], r["sample"]): r for r in native_rows}
    for jr in json_rows:
        nr = by_key_nt.get((jr["run"], jr["sample"]), {})
        gt_lab = ((gt_map.get(jr["sample"]) or {}).get("verdict") or {}).get("label", "-")
        j_rep = jr.get("report") or {}
        n_rep = nr.get("report") or {}
        j_lab = (j_rep.get("verdict") or {}).get("label", "LỖI")
        n_lab = (n_rep.get("verdict") or {}).get("label", "LỖI")
        j_fe = (j_rep.get("stats") or {}).get("format_errors", "-")
        n_fe = (n_rep.get("stats") or {}).get("format_errors", "-")
        j_s = (j_rep.get("stats") or {}).get("seconds", "-")
        n_s = (n_rep.get("stats") or {}).get("seconds", "-")
        lines.append(f"| `{jr['sample']}` (lần {jr['run']}) | `{gt_lab}` | `{j_lab}` | `{n_lab}` | {j_fe} / {n_fe} | {j_s} / {n_s} |")
    return "\n".join(lines) + "\n"


def run_comparison(cfg: dict, samples: list[Sample], gt_map: dict[str, dict], out_dir: Path,
                   runs: int = 1, mock: bool = False, model: str | None = None,
                   no_guard: bool = False, max_steps: int | None = None,
                   sets: list[str] | None = None, progress=print) -> dict:
    """Chạy lần lượt `json_parse` và `native_tools` trên cùng danh sách mẫu và lưu báo cáo so sánh."""
    out_dir.mkdir(parents=True, exist_ok=True)
    mode_results: dict[str, list[dict]] = {}
    used_model = model or cfg.get("llm", {}).get("model")

    for mode_name, native_flag in (("json_parse", False), ("native_tools", True)):
        progress(f"=== Chế độ: {mode_name} (native_tool_calling={native_flag}) ===")
        mode_dir = out_dir / mode_name
        agent, acfg, llm = build_agent(dict(cfg), mode_dir, mock, model, no_guard, max_steps,
                                       native_tools=native_flag)
        used_model = getattr(llm, "model", used_model)
        manifest = {
            "tag": mode_name,
            "created_at": datetime.now().isoformat(timespec="seconds"),
            "mock": mock,
            "model": used_model,
            "prompt_injection_guard": acfg.prompt_injection_guard,
            "native_tool_calling": acfg.native_tool_calling,
            "max_steps": acfg.max_steps,
            "sets": sets or [],
            "git_commit": _git_commit(),
        }
        run_eval(samples, runs, mode_dir, agent, manifest, progress=progress)
        mode_results[mode_name] = load_results(mode_dir)

    summary = {
        "created_at": datetime.now().isoformat(timespec="seconds"),
        "model": used_model,
        "mock": mock,
        "sets": sets or [],
        "sample_count": len(samples),
        "runs": runs,
        "modes": {
            "json_parse": compute_mode_stats(mode_results["json_parse"], gt_map),
            "native_tools": compute_mode_stats(mode_results["native_tools"], gt_map),
        },
    }
    md = format_comparison_md(summary, mode_results["json_parse"], mode_results["native_tools"], gt_map)
    (out_dir / "comparison.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    (out_dir / "comparison.md").write_text(md, encoding="utf-8")
    return summary


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m eval.compare_tool_calling")
    ap.add_argument("--runs", type=int, default=1, help="số lần chạy mỗi mẫu cho mỗi chế độ")
    ap.add_argument("--sets", nargs="+", choices=SETS, default=["benign"])
    ap.add_argument("--samples", nargs="+", help="chỉ chạy các id mẫu này")
    ap.add_argument("--limit", type=int, help="tối đa N mẫu mỗi bộ")
    ap.add_argument("--config", default="config.yaml")
    ap.add_argument("--model", help="ghi đè llm.model, vd. qwen2.5:3b hoặc qwen2.5:7b")
    ap.add_argument("--max-steps", type=int)
    ap.add_argument("--no-guard", action="store_true")
    ap.add_argument("--mock", action="store_true", help="dùng MockLLM để thử pipeline")
    ap.add_argument("--out", default="eval/results")
    a = ap.parse_args(argv)

    try:
        from dotenv import load_dotenv
        load_dotenv()
    except ImportError:
        pass

    in_vm = os.environ.get("CMP198_SANDBOX") == "1"
    if not in_vm:
        if not a.mock:
            print("Từ chối chạy: chưa đặt CMP198_SANDBOX=1. Chạy thật chỉ dùng trên VM (hoặc bộ sạch nếu được phép).",
                  file=sys.stderr)
            return 3
        if set(a.sets) - {"benign"}:
            print("Ngoài VM, --mock chỉ được chạy với --sets benign.", file=sys.stderr)
            return 3

    cfg = _load_config(a.config)
    paths = cfg.get("paths", {})
    data_dir = PROJECT_ROOT / paths.get("data", "data")
    gt_dir = PROJECT_ROOT / paths.get("ground_truth", "data/ground_truth")
    samples, warnings = discover(data_dir, gt_dir, a.sets, set(a.samples) if a.samples else None, a.limit)
    for w in warnings:
        print(f"cảnh báo: {w}", file=sys.stderr)
    if not samples:
        print("không có mẫu nào để so sánh", file=sys.stderr)
        return 2

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_dir = Path(a.out) / f"{ts}_compare"
    gt_map = load_ground_truth(gt_dir)
    summary = run_comparison(cfg, samples, gt_map, out_dir, runs=a.runs, mock=a.mock,
                             model=a.model, no_guard=a.no_guard, max_steps=a.max_steps, sets=a.sets)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    print((out_dir / "comparison.md").read_text(encoding="utf-8"))
    print(f"Đã lưu: {out_dir / 'comparison.md'} và {out_dir / 'comparison.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
