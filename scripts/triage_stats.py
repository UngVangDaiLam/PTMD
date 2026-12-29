"""Đo bước triage và quy tắc dừng sớm trên bộ mẫu, KHÔNG dùng LLM (vài phút, không phải vài giờ).

    python -m scripts.triage_stats --password infected --out reports/triage-stats.md   # trong VM, cả hai bộ
    python -m scripts.triage_stats --sets benign                                       # ngoài VM, chỉ gói sạch
    python -m scripts.triage_stats --no-scan                                           # chỉ triage, bỏ Semgrep/GuardDog

Chạy trước khi đo bằng Ollama để biết:
- mẫu độc có bị triage xếp mức low không (ở mức low chỉ có Semgrep quét, không có GuardDog);
- gói sạch có bị quy tắc dừng sớm kết luận độc không (phải bằng 0);
- điểm của từng dấu hiệu và hai mốc 2 / 8 có hợp lý không: dấu hiệu nào gặp ở gói độc nhiều hơn gói sạch.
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

from agent.triage import LEVELS, decisive, escalate, scan_code, triage
from tools.registry import Registry, tool_config_from
from tools.safe_extract import extracted, limits_from_config, package_root
from tools.samples import is_archive, iter_samples

SETS = ("malicious", "benign", "injection")
SCANNERS = ("semgrep_scan", "guarddog_scan")


def _label(signal: str) -> str:
    """Gộp nhãn có kèm chi tiết: "3 IOC (URL/IP/webhook) trong mã", "setup.py có lời gọi đáng ngờ: ..."."""
    return "IOC trong mã" if signal.endswith("trong mã") else signal.split(":")[0].split(",")[0]


def calibration(rows: list[dict]) -> list[str]:
    """Số liệu để biện minh (hoặc sửa) điểm và mốc: tần suất từng dấu hiệu, số gói mỗi mức nếu đổi mốc."""
    sets = {s: [r for r in rows if r["set"] == s and r["score"] is not None] for s in ("malicious", "benign")}
    sets = {s: rs for s, rs in sets.items() if rs}
    freq = {s: Counter(lb for r in rs for lb in r["labels"]) for s, rs in sets.items()}
    head = " | ".join(f"{s} ({len(rs)})" for s, rs in sets.items())
    L = ["", "## Điểm và mốc có hợp lý không", "", f"| Dấu hiệu, số gói có | {head} |", "|---|" + "---|" * len(sets)]
    for lb in sorted(set().union(*freq.values()), key=lambda x: (-max(f[x] for f in freq.values()), x)):
        L.append(f"| {lb} | " + " | ".join(str(f[lb]) for f in freq.values()) + " |")
    # Gói có tổ hợp (giải mã/exec đi cùng mạng/lệnh) luôn là high, không phụ thuộc mốc điểm.
    combo = lambda r: r["combo"]
    L += ["", f"| Nếu đổi mốc | {head} |", "|---|" + "---|" * len(sets)]
    for n in (1, 2, 3, 4):
        L.append(f"| xếp low khi dưới {n} điểm | " + " | ".join(str(sum(r["score"] < n and not combo(r) for r in rs)) for rs in sets.values()) + " |")
    for n in (6, 8, 10, 12):
        L.append(f"| xếp high khi từ {n} điểm | " + " | ".join(str(sum(r["score"] >= n or combo(r) for r in rs)) for rs in sets.values()) + " |")
    return L


def measure(path: Path, sample: str, set_name: str, cfg: dict, password: str | None, scan: bool = True,
            registry_factory=Registry) -> dict:
    """Triage một gói, rồi chạy từng scanner và áp quy tắc nâng mức / dừng sớm như trong agent."""
    row: dict = {"set": set_name, "sample": sample, "level": None, "final_level": None, "score": None, "combo": False, "labels": [],
                 "stop": [], "errors": []}
    try:
        with extracted(path, None, limits_from_config(cfg), password.encode() if password else None) as ex:
            root = package_root(ex.root)
            reg = registry_factory(root=root, tool_config=tool_config_from(cfg))
            meta = reg.call("read_metadata", {"path": "."})
            tr = triage(meta.output if meta.ok else {}, root)
            row.update(level=tr["level"], final_level=tr["level"], score=tr["score"], combo=tr["combo"])
            row["labels"] = sorted({_label(s["signal"]) for s in tr["signals"] + scan_code(root)})
            # Như trong agent: ở mức low code chỉ tự quét Semgrep; có phát hiện thì mới nâng mức và mở GuardDog.
            for tool in SCANNERS if scan else ():
                was_low = tr["level"] == "low"
                if was_low and tool != "semgrep_scan":
                    continue
                res = reg.call(tool, {"path": "."})
                if not res.ok:
                    row["errors"].append(f"{tool}: {str(res.output.get('error') or res.output)[:120]}")
                    continue
                escalate(tr, tool, res.output)
                if not was_low and (why := decisive(tr, tool, res.output)):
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
    L += calibration(rows)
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
