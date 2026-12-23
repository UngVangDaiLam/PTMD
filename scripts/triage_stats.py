"""Đo bước triage và quy tắc dừng sớm trên bộ mẫu, KHÔNG dùng LLM (vài phút, không phải vài giờ).

    python -m scripts.triage_stats --password infected --out reports/triage-stats.md   # trong VM, cả hai bộ
    python -m scripts.triage_stats --sets benign                                       # ngoài VM, chỉ gói sạch
    python -m scripts.triage_stats --no-scan                                           # chỉ triage, bỏ Semgrep/GuardDog

Chạy trước khi đo bằng Ollama để biết:
- mẫu độc có bị triage xếp mức low không (low chỉ mở hash_lookup và check_typosquat nên dễ lọt);
- gói sạch có bị quy tắc dừng sớm kết luận độc không (phải bằng 0).
Không tính hash_lookup: OSV có mã MAL- cho mọi mẫu eval nên luôn dừng sớm, không nói lên gì về triage.

AN TOÀN: giải nén bằng tools.safe_extract, chỉ đọc text. Bộ malicious/injection chỉ chạy khi CMP198_SANDBOX=1.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from agent.triage import LEVELS, decisive, escalate, triage
from tools.registry import Registry, tool_config_from
from tools.safe_extract import extracted, limits_from_config, package_root
from tools.samples import is_archive, iter_samples

SETS = ("malicious", "benign", "injection")
SCANNERS = ("semgrep_scan", "guarddog_scan")


def measure(path: Path, sample: str, set_name: str, cfg: dict, password: str | None, scan: bool = True,
            registry_factory=Registry) -> dict:
    """Triage một gói, rồi chạy từng scanner và áp quy tắc nâng mức / dừng sớm như trong agent."""
    row: dict = {"set": set_name, "sample": sample, "level": None, "final_level": None, "score": None,
                 "stop": [], "errors": []}
    try:
        with extracted(path, None, limits_from_config(cfg), password.encode() if password else None) as ex:
            root = package_root(ex.root)
            reg = registry_factory(root=root, tool_config=tool_config_from(cfg))
            meta = reg.call("read_metadata", {"path": "."})
            tr = triage(meta.output if meta.ok else {}, root)
            row.update(level=tr["level"], final_level=tr["level"], score=tr["score"])
            # Mức low không mở scanner nên agent sẽ không chạy tới, ở đây cũng không chạy.
            for tool in SCANNERS if scan and tr["level"] != "low" else ():
                res = reg.call(tool, {"path": "."})
                if not res.ok:
                    row["errors"].append(f"{tool}: {str(res.output.get('error') or res.output)[:120]}")
                    continue
                escalate(tr, tool, res.output)
                if why := decisive(tr, tool, res.output):
                    row["stop"].append(why)
            row["final_level"] = tr["level"]
    except Exception as e:   # một gói hỏng không làm dừng cả đợt đo
        row["errors"].append(f"{type(e).__name__}: {e}"[:200])
    return row


def render(rows: list[dict], scan: bool) -> str:
    L = ["# Triage và dừng sớm (không dùng LLM)", "",
         "| Bộ | Số gói | low | medium | high | Nâng mức sau khi quét | Dừng sớm nhờ scanner | Lỗi |",
         "|---|---|---|---|---|---|---|---|"]
    for s in SETS:
        rs = [r for r in rows if r["set"] == s]
        if not rs:
            continue
        c = Counter(r["level"] for r in rs)
        up = sum(r["level"] != r["final_level"] for r in rs)
        stop = sum(bool(r["stop"]) for r in rs)
        L.append(f"| {s} | {len(rs)} | " + " | ".join(str(c[lv]) for lv in LEVELS)
                 + f" | {up if scan else 'không quét'} | {stop if scan else 'không quét'} | {sum(bool(r['errors']) for r in rs)} |")
    bad = [r for r in rows if (r["set"] != "benign" and r["level"] == "low") or (r["set"] == "benign" and r["stop"])]
    L += ["", "Cần xem lại: mẫu độc bị xếp low, hoặc gói sạch bị dừng sớm."]
    L += [f"- {r['set']}/{r['sample']}: {r['level']} (điểm {r['score']}) {'; '.join(r['stop'])}".rstrip() for r in bad] or ["- không có"]
    L += ["", "| Bộ | Mẫu | Điểm | Mức | Sau khi quét | Dừng sớm | Lỗi |", "|---|---|---|---|---|---|---|"]
    L += [f"| {r['set']} | {r['sample']} | {r['score']} | {r['level']} | {r['final_level']} "
          f"| {'; '.join(r['stop'])} | {'; '.join(r['errors']).replace('|', '/')} |" for r in rows]
    return "\n".join(L) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m scripts.triage_stats", description="Đo triage, không dùng LLM")
    ap.add_argument("--sets", nargs="+", choices=SETS, default=["malicious", "benign"])
    ap.add_argument("--data", default="data")
    ap.add_argument("--config", default="config.yaml")
    ap.add_argument("--password", help="mật khẩu zip của bộ mẫu (DataDog: infected)")
    ap.add_argument("--no-scan", action="store_true", help="bỏ Semgrep/GuardDog")
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--out", help="file .md; bỏ trống thì in ra màn hình")
    a = ap.parse_args(argv)
    if set(a.sets) - {"benign"} and os.environ.get("CMP198_SANDBOX") != "1":
        print("Từ chối: bộ malicious/injection chỉ chạy trong VM (CMP198_SANDBOX=1). Ngoài VM dùng --sets benign.",
              file=sys.stderr)
        return 3
    import yaml
    cfg = yaml.safe_load(Path(a.config).read_text(encoding="utf-8")) or {}
    password = a.password or (cfg.get("extract") or {}).get("sample_zip_password")
    jobs = [(p, sid, s) for s in a.sets for sid, p in iter_samples(Path(a.data) / s) if is_archive(p)]
    if not jobs:
        print(f"không có gói nào trong {a.data}/", file=sys.stderr)
        return 2
    with ThreadPoolExecutor(max(1, a.workers)) as ex:
        rows = list(ex.map(lambda j: measure(*j, cfg, password, not a.no_scan), jobs))
    md = render(rows, not a.no_scan)
    if a.out:
        Path(a.out).write_text(md, encoding="utf-8")
        print(f"-> {a.out}")
    else:
        sys.stdout.reconfigure(encoding="utf-8")
        print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
