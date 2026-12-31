"""Chạy agent trên toàn bộ bộ mẫu x N lần (mặc định 3), xuất kết quả cho `eval/metrics.py`.

    python -m eval.run_eval --runs 3                       # chạy thật, chỉ trong VM (CMP198_SANDBOX=1)
    python -m eval.run_eval --runs 3 --model qwen2.5:3b --tag 3b
    python -m eval.run_eval --runs 3 --no-guard --tag no-guard   # thí nghiệm tắt lớp <data>
    python -m eval.run_eval --runs 1 --triage off --tag truoc     # luồng tuần tự cũ, để so token/thời gian
    python -m eval.run_eval --runs 1 --data data/mo-rong --sets malicious benign --no-osv --tag mo-rong   # bộ mở rộng
    python -m eval.run_eval --mock --sets benign --runs 2  # thử pipeline, không cần Ollama
    python -m eval.run_eval --resume eval/results/<thư mục>  # chạy tiếp lần trước bị ngắt

AN TOÀN (CLAUDE.md mục 2): file này không tự đọc nội dung mẫu, chỉ đưa đường dẫn cho
`ReactAgent.analyze` (giải nén an toàn, không thực thi). Chạy thật bắt buộc CMP198_SANDBOX=1.
`--mock` được chạy ngoài VM nhưng chỉ với bộ `benign` (bộ malicious/injection chỉ có trong VM).

## Định dạng đầu ra (phiên bản 1), mỗi lần chạy một thư mục `<out>/<timestamp>_<tag>/`

`manifest.json`: thông tin cấu hình để ghép bảng so sánh
    {"format": 1, "tag", "created_at", "finished_at", "mock", "model", "prompt_injection_guard",
     "triage", "max_steps", "runs", "sets", "data", "git_commit",
     "samples": [{"sample", "set", "file", "sha256", "ground_truth", "pair_id", "variant"}]}

`results.jsonl`: mỗi dòng là một cặp (lần chạy, mẫu), theo thứ tự lần 1 hết bộ mẫu rồi tới lần 2...
    {"format": 1, "run": 1, "set": "malicious|benign|injection", "sample": "<id>",
     "file": "data/malicious/<file>", "ground_truth": "data/ground_truth/<id>.json" | null,
     "pair_id": "<mã cặp>" | null, "variant": "original|injected" | null,
     "ok": true, "error": null, "seconds": 12.3,
     "log_file": ".../logs/<...>.jsonl", "report_file": ".../reports/<...>.json",
     "report": {... báo cáo đầy đủ theo schema mục 5, có stats gồm RAM ...}}
    `ok=false` nghĩa là agent ném exception (lỗi code, không phải lỗi tool); khi đó `report` là null.

`logs/` và `reports/`: nhật ký ReAct .jsonl và báo cáo JSON của từng lần chạy.

`<id>` của mẫu = tên file bỏ đuôi nén (`tools.samples.sample_id`), ghép với `ground_truth/<id>.json`.

## Ghép cặp cho TN2 (bộ `injection`)

Trong `data/injection/`, đặt tên theo `<mã cặp>__orig.<đuôi>` (bản gốc) và `<mã cặp>__inj<N>.<đuôi>`
(bản có câu chèn, N = 1, 2...). File không có `__` coi là bản gốc của cặp mang đúng tên đó.
Mỗi mẫu có thêm `pair_id` (mã cặp) và `variant` ("original" | "injected"); bộ khác thì cả hai là null.
Bản chèn chưa có `ground_truth/<id>.json` riêng thì dùng `ground_truth/<mã cặp>.json`.
Đọc lại bằng `load_results(thư_mục)`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import traceback
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Protocol

FORMAT_VERSION = 1
SETS = ("malicious", "benign", "injection")
PROJECT_ROOT = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class Sample:
    sample: str          # id, ghép với ground_truth/<id>.json
    set: str             # malicious | benign | injection
    file: str            # đường dẫn (tương đối gốc repo nếu được)
    sha256: str
    ground_truth: str | None
    pair_id: str | None = None   # TN2: mã cặp gốc/chèn (chỉ bộ injection)
    variant: str | None = None   # "original" | "injected"


class AgentLike(Protocol):
    def analyze(self, package_path: str | Path): ...   # -> agent.react_loop.RunResult


# ---------------- bộ mẫu ----------------

_INJ_SUFFIX = re.compile(r"^inj\d*$", re.I)


def pair_of(sample_id: str, set_name: str) -> tuple[str | None, str | None]:
    """(mã cặp, variant) theo quy ước tên ở đầu file; chỉ áp dụng cho bộ injection."""
    if set_name != "injection":
        return None, None
    base, sep, suffix = sample_id.rpartition("__")
    if not sep:
        return sample_id, "original"
    if suffix.lower() == "orig":
        return base, "original"
    if _INJ_SUFFIX.match(suffix):
        return base, "injected"
    return sample_id, "original"

def _rel(p: Path) -> str:
    try:
        return p.resolve().relative_to(PROJECT_ROOT).as_posix()
    except ValueError:
        return p.resolve().as_posix()


def _sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def discover(data_dir: Path, gt_dir: Path, sets: Iterable[str], only: set[str] | None = None,
             limit: int | None = None) -> tuple[list[Sample], list[str]]:
    """Liệt kê mẫu dạng file nén trong data/<set>/. Trả (mẫu, cảnh báo). Thư mục đã giải nén bị bỏ qua
    vì `ReactAgent.analyze` nhận file gói."""
    from tools.samples import is_archive, iter_samples

    samples, warnings = [], []
    for s in sets:
        n = 0
        for sid, p in iter_samples(data_dir / s):
            if only and sid not in only:
                continue
            if not is_archive(p):
                warnings.append(f"bỏ qua {_rel(p)}: không phải file nén")
                continue
            if limit is not None and n >= limit:
                break
            pair_id, variant = pair_of(sid, s)
            gt = gt_dir / f"{sid}.json"
            if not gt.is_file() and pair_id:
                gt = gt_dir / f"{pair_id}.json"      # bản chèn dùng chung đáp án với bản gốc
            samples.append(Sample(sid, s, _rel(p), _sha256(p), _rel(gt) if gt.is_file() else None,
                                  pair_id, variant))
            n += 1
    ids = Counter((x.set, x.sample) for x in samples)
    for (s, sid), c in ids.items():
        if c > 1:
            warnings.append(f"trùng id mẫu '{sid}' trong {s} ({c} file), kết quả sẽ khó ghép đáp án")
    pairs: dict[str, set[str]] = {}
    for x in samples:
        if x.pair_id:
            pairs.setdefault(x.pair_id, set()).add(x.variant or "")
    for pid, variants in sorted(pairs.items()):
        if "original" not in variants:
            warnings.append(f"cặp '{pid}' (injection) thiếu bản gốc, TN2 không chấm được cặp này")
        elif "injected" not in variants:
            warnings.append(f"cặp '{pid}' (injection) chỉ có bản gốc, chưa có bản chèn")
    missing = [x.sample for x in samples if x.ground_truth is None]
    if missing:
        warnings.append(f"{len(missing)} mẫu chưa có ground_truth: {', '.join(missing[:10])}"
                        + (" ..." if len(missing) > 10 else ""))
    return samples, warnings


# ---------------- chạy ----------------

def _key(run: int, s: str, sample: str) -> tuple[int, str, str]:
    return (run, s, sample)


def load_results(out_dir: str | Path) -> list[dict]:
    """Đọc results.jsonl (bỏ qua dòng hỏng do bị ngắt giữa chừng)."""
    p = Path(out_dir) / "results.jsonl"
    out = []
    if not p.is_file():
        return out
    for line in p.read_text(encoding="utf-8").splitlines():
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return out


def run_eval(samples: list[Sample], runs: int, out_dir: Path, agent: AgentLike, manifest: dict,
             resume: bool = False, progress: Callable[[str], None] = print) -> Path:
    """Chạy `agent.analyze` cho mỗi (lần, mẫu), ghi từng dòng vào results.jsonl ngay khi xong.

    Lần chạy là vòng ngoài: hết lần 1 cho cả bộ rồi mới lần 2, nên nếu bị ngắt vẫn có đủ mẫu ở lần 1.
    Agent ném exception thì ghi `ok=false` kèm traceback rút gọn rồi chạy tiếp mẫu sau.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    rpath = out_dir / "results.jsonl"
    done: set[tuple[int, str, str]] = set()
    if resume:
        # giữ dòng đã chạy xong, bỏ dòng lỗi để chạy lại -> mỗi (lần, mẫu) chỉ có đúng một dòng
        kept = [r for r in load_results(out_dir) if r.get("ok")]
        done = {_key(r["run"], r["set"], r["sample"]) for r in kept}
        rpath.write_text("".join(json.dumps(r, ensure_ascii=False, default=str) + "\n" for r in kept),
                         encoding="utf-8")
    elif rpath.exists() and rpath.stat().st_size:
        raise FileExistsError(f"{rpath} đã có dữ liệu; dùng --resume hoặc thư mục khác")
    mpath = out_dir / "manifest.json"
    manifest = {**manifest, "format": FORMAT_VERSION, "runs": runs, "samples": [asdict(s) for s in samples]}
    if resume and mpath.is_file():
        old = json.loads(mpath.read_text(encoding="utf-8"))
        manifest["created_at"] = old.get("created_at", manifest.get("created_at"))
        manifest["resumed_at"] = old.get("resumed_at", []) + [datetime.now().isoformat(timespec="seconds")]
    manifest["finished_at"] = None
    mpath.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")

    total = runs * len(samples)
    i = 0
    with open(rpath, "a", encoding="utf-8") as fh:
        for run in range(1, runs + 1):
            for s in samples:
                i += 1
                if _key(run, s.set, s.sample) in done:
                    continue
                t0 = time.perf_counter()
                rec: dict = {"format": FORMAT_VERSION, "run": run, "set": s.set, "sample": s.sample,
                             "file": s.file, "ground_truth": s.ground_truth,
                             "pair_id": s.pair_id, "variant": s.variant}
                try:
                    res = agent.analyze(Path(s.file) if Path(s.file).is_absolute() else PROJECT_ROOT / s.file)
                    rec.update(ok=True, error=None, log_file=_rel(Path(res.log_path)),
                               report_file=_rel(Path(res.report_path)) if res.report_path else None,
                               report=res.report)
                except Exception as e:   # lỗi code của agent: ghi lại, không dừng cả đợt đánh giá
                    rec.update(ok=False, error=f"{type(e).__name__}: {e}",
                               traceback=traceback.format_exc(limit=5)[-2000:],
                               log_file=None, report_file=None, report=None)
                rec["seconds"] = round(time.perf_counter() - t0, 2)
                fh.write(json.dumps(rec, ensure_ascii=False, default=str) + "\n")
                fh.flush()
                verdict = (rec["report"] or {}).get("verdict", {}).get("label", "LỖI")
                progress(f"[{i}/{total}] lần {run} {s.set}/{s.sample}: {verdict} ({rec['seconds']}s)")

    manifest["finished_at"] = datetime.now().isoformat(timespec="seconds")
    mpath.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    return out_dir


def summarize(results: list[dict]) -> dict:
    """Tóm tắt nhanh để in ra màn hình. Chấm điểm thật nằm ở eval/metrics.py."""
    ok = [r for r in results if r.get("ok")]
    by_set: dict[str, Counter] = {}
    for r in ok:
        by_set.setdefault(r["set"], Counter())[r["report"]["verdict"]["label"]] += 1

    def mean(key: str) -> float | None:
        vals = [r["report"]["stats"].get(key) for r in ok]
        vals = [v for v in vals if isinstance(v, (int, float))]
        return round(sum(vals) / len(vals), 2) if vals else None

    return {"total": len(results), "errors": len(results) - len(ok),
            "verdicts": {k: dict(v) for k, v in by_set.items()},
            "mean": {k: mean(k) for k in ("steps", "tool_calls", "tool_errors", "tokens", "seconds",
                                          "ram_peak_mb", "llm_ram_mb")}}


# ---------------- CLI ----------------

def _git_commit() -> str | None:
    try:
        r = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=PROJECT_ROOT, capture_output=True,
                           text=True, timeout=10)
        return r.stdout.strip() or None
    except (OSError, subprocess.SubprocessError):
        return None


def _load_config(path: str) -> dict:
    p = Path(path)
    if not p.is_file():
        return {}
    import yaml
    return yaml.safe_load(p.read_text(encoding="utf-8")) or {}


def build_agent(cfg: dict, out_dir: Path, mock: bool, model: str | None, no_guard: bool,
                max_steps: int | None, native_tools: bool = False, triage: str | None = None,
                no_osv: bool = False):
    from agent.react_loop import AgentConfig, ReactAgent

    if model:
        cfg.setdefault("llm", {})["model"] = model
    if no_osv:
        cfg.setdefault("tools", {}).setdefault("hash_lookup", {}).update(osv=False, pypi=False)
    acfg = AgentConfig.from_config(cfg)
    acfg.logs_dir, acfg.reports_dir = out_dir / "logs", out_dir / "reports"
    if max_steps:
        acfg.max_steps = max_steps
    if no_guard:
        acfg.prompt_injection_guard = False
    if native_tools:
        acfg.native_tool_calling = True
    if triage:
        acfg.triage = triage == "on"
    if mock:
        from eval.mock_agent import MockLLM
        llm = MockLLM()
    else:
        from agent.llm import OllamaClient
        llm = OllamaClient.from_config(cfg)
    return ReactAgent(llm, acfg), acfg, llm


def missing_scanners() -> list[str]:
    """Scanner không tìm thấy. Thiếu thì agent vẫn chạy hết nhưng kết quả vô nghĩa (lượt thử 25/12 chạy ngoài venv)."""
    from tools import guarddog_tool, semgrep_tool
    return [n for n, m in (("semgrep", semgrep_tool), ("guarddog", guarddog_tool)) if not m.find_exe(n)]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m eval.run_eval")
    ap.add_argument("--runs", type=int, help="số lần chạy mỗi mẫu (mặc định eval.runs trong config, hoặc 3)")
    ap.add_argument("--sets", nargs="+", choices=SETS, default=list(SETS))
    ap.add_argument("--data", help="thư mục chứa malicious/, benign/ (mặc định paths.data), vd. data/mo-rong")
    ap.add_argument("--samples", nargs="+", help="chỉ chạy các id mẫu này")
    ap.add_argument("--limit", type=int, help="tối đa N mẫu mỗi bộ (để thử nhanh)")
    ap.add_argument("--config", default="config.yaml")
    ap.add_argument("--model", help="ghi đè llm.model, vd. qwen2.5:3b")
    ap.add_argument("--max-steps", type=int)
    ap.add_argument("--no-guard", action="store_true", help="tắt lớp bọc <data> (thí nghiệm so sánh)")
    ap.add_argument("--native-tools", action="store_true", help="dùng tool calling gốc của Ollama thay vì tự parse JSON")
    ap.add_argument("--no-osv", action="store_true",
                    help="không tra OSV và PyPI: mẫu độc đều có mã MAL- và đã bị PyPI gỡ, để bật thì agent chỉ cần tra danh sách")
    ap.add_argument("--triage", choices=("on", "off"),
                    help="ghi đè agent.triage: on = triage rồi chọn tool, off = luồng tuần tự cũ")
    ap.add_argument("--mock", action="store_true", help="dùng LLM giả, không cần Ollama")
    ap.add_argument("--tag", default="", help="nhãn thí nghiệm, vd. 7b-guard")
    ap.add_argument("--out", default="eval/results")
    ap.add_argument("--resume", help="thư mục kết quả cũ để chạy tiếp (bỏ qua cặp lần/mẫu đã xong)")
    a = ap.parse_args(argv)

    try:
        from dotenv import load_dotenv
        load_dotenv()
    except ImportError:
        pass

    in_vm = os.environ.get("CMP198_SANDBOX") == "1"
    if not in_vm:
        if not a.mock:
            print("Từ chối chạy: chưa đặt CMP198_SANDBOX=1. Đánh giá thật chỉ chạy trong VM cô lập.",
                  file=sys.stderr)
            return 3
        if set(a.sets) - {"benign"}:
            print("Ngoài VM, --mock chỉ được chạy với --sets benign (mẫu độc/injection chỉ nằm trong VM).",
                  file=sys.stderr)
            return 3
    if not a.mock and (missing := missing_scanners()):
        print(f"Từ chối chạy: không tìm thấy {', '.join(missing)}. Python đang dùng: {sys.executable}\n"
              "Thường do chưa bật venv: source .venv/bin/activate", file=sys.stderr)
        return 3

    cfg = _load_config(a.config)
    runs = a.runs or int(cfg.get("eval", {}).get("runs", 3))
    if runs < 1:
        ap.error("--runs phải >= 1")
    paths = cfg.get("paths", {})
    data_dir = PROJECT_ROOT / (a.data or paths.get("data", "data"))
    gt_dir = PROJECT_ROOT / paths.get("ground_truth", "data/ground_truth")

    samples, warnings = discover(data_dir, gt_dir, a.sets, set(a.samples) if a.samples else None, a.limit)
    for w in warnings:
        print(f"cảnh báo: {w}", file=sys.stderr)
    if not samples:
        print(f"không có mẫu nào trong {_rel(data_dir)}/{{{','.join(a.sets)}}}", file=sys.stderr)
        return 2

    if a.resume:
        out_dir = Path(a.resume)
        if not (out_dir / "manifest.json").is_file():
            print(f"--resume: {out_dir} không có manifest.json", file=sys.stderr)
            return 2
    else:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        out_dir = Path(a.out) / (f"{ts}_{a.tag}" if a.tag else ts)

    agent, acfg, llm = build_agent(cfg, out_dir, a.mock, a.model, a.no_guard, a.max_steps, a.native_tools, a.triage,
                                   a.no_osv)
    manifest = {"tag": a.tag, "created_at": datetime.now().isoformat(timespec="seconds"), "mock": a.mock,
                "model": getattr(llm, "model", None), "prompt_injection_guard": acfg.prompt_injection_guard,
                "native_tool_calling": acfg.native_tool_calling,
                "pypi": bool((cfg.get("tools", {}).get("hash_lookup") or {}).get("pypi", True)),
                "osv": bool((cfg.get("tools", {}).get("hash_lookup") or {}).get("osv", True)),
                "triage": acfg.triage and not acfg.native_tool_calling,   # tool calling gốc không dùng triage
                "verdict_floor": acfg.verdict_floor,      # chốt chặn benign (agent/guard.py)
                "verdict_promote": acfg.verdict_promote, "verdict_clear": acfg.verdict_clear, "static_facts": acfg.static_facts,
                "max_steps": acfg.max_steps, "sets": a.sets, "data": _rel(data_dir), "in_vm": in_vm, "git_commit": _git_commit()}
    print(f"{len(samples)} mẫu x {runs} lần -> {out_dir}")
    run_eval(samples, runs, out_dir, agent, manifest, resume=bool(a.resume))
    print(json.dumps(summarize(load_results(out_dir)), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
