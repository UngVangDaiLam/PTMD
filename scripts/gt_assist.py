"""Hỗ trợ việc của Trí Hoàng (phân công v4, giai đoạn 2, mục 4 và 6). CHỈ chạy trong VM.

    # 1) Gợi ý IOC + ATT&CK cho đáp án 10 cặp injection (in ra màn hình, chưa ghi gì)
    python -m scripts.gt_assist inj
    # ghi bản nháp vào data/ground_truth/injNN.json (có cờ "draft": true, phải kiểm lại rồi xoá cờ)
    python -m scripts.gt_assist inj --write

    # 1b) Như trên cho đáp án 25 mẫu eval; --write GỘP với đáp án cũ (cái cũ gắn nhãn chưa có dẫn chứng)
    python -m scripts.gt_assist eval
    python -m scripts.gt_assist eval --write

    # 1c) Tạo nháp đáp án cho 75 mẫu độc bộ mở rộng vào data/gt_draft/ (KHÔNG ghi thẳng vào data/ground_truth, vì
    #     eval.metrics chấm mọi file trong đó). Kiểm xong mẫu nào thì xoá cờ "draft" và chuyển file sang data/ground_truth.
    python -m scripts.gt_assist mo-rong --write
    # xem tiến độ và lỗi của đáp án đủ 100 mẫu (25 cũ + 75 mới); chạy được ngoài VM vì không mở mẫu
    python -m scripts.gt_assist check

    # 2) Liệt kê mẫu độc mà Semgrep chưa bắt ở mức ERROR (đọc scan.jsonl mới nhất của scan_samples)
    python -m scripts.gt_assist gaps
    # kèm vài dòng mã quanh chỗ GuardDog báo, để biết cần viết rule Semgrep cho mẫu mã nào
    python -m scripts.gt_assist gaps --show

    # 3) Đọc mã mẫu để kiểm lại đáp án: liệt kê file, rồi in một file có số dòng
    python -m scripts.gt_assist show 2024-11-07-e3po-v912.6
    python -m scripts.gt_assist show 2024-11-07-e3po-v912.6 setup.py --start 1 --count 80

An toàn:
- Đòi CMP198_SANDBOX=1. Chỉ giải nén an toàn và ĐỌC file dạng text, không cài, import hay chạy gì.
- IOC gợi ý lấy bằng regex (tools.common.extract_iocs) và rule GuardDog/Semgrep: đây chỉ là
  NHÁP. Đáp án phải do người kiểm lại bằng cách đọc mã (vd. `less`), bỏ IOC sai, thêm IOC regex
  không thấy (chuỗi base64, host ghép chuỗi...). Nếu chép nguyên gợi ý thì đáp án sẽ thiên về
  chính công cụ của agent và điểm sẽ đẹp giả.
- Đoạn mã in ra ở `gaps --show` chỉ hiện trên màn hình VM, không ghi ra file.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
from pathlib import Path

from tools import guarddog_tool, semgrep_tool
from tools.common import extract_iocs, iter_files, read_text, trunc
from tools.registry import tool_config_from
from tools.samples import open_sample

PROJECT_ROOT = Path(__file__).resolve().parent.parent

TEXT_SUFFIXES = {".py", ".cfg", ".toml", ".txt", ".json", ".sh", ".ps1", ".bat", ".js", ".yml", ".yaml", ""}

# rule -> kỹ thuật ATT&CK gợi ý. T1195.002 luôn có (gói PyPI độc = chuỗi cung ứng).
SUPPLY_CHAIN = ("T1195.002", "Supply Chain Compromise: Compromise Software Supply Chain")
RULE_ATTACK: dict[str, list[tuple[str, str]]] = {
    # Semgrep (rules/semgrep/pypi_malicious.yml)
    "cmp198-install-hook-network": [("T1059.006", "Command and Scripting Interpreter: Python")],
    "cmp198-install-hook-exec": [("T1059.006", "Command and Scripting Interpreter: Python")],
    # setup.py chạy lệnh hệ thống: chưa biết là sh, cmd hay PowerShell nên để mã cha; người viết
    # đáp án đọc mã rồi đổi sang T1059.004 / T1059.003 / T1059.001.
    "cmp198-setup-shell": [("T1059", "Command and Scripting Interpreter")],
    "cmp198-exec-decoded": [("T1027", "Obfuscated Files or Information"),
                            ("T1059.006", "Command and Scripting Interpreter: Python")],
    "cmp198-long-base64-blob": [("T1027", "Obfuscated Files or Information")],
    "cmp198-env-exfil": [("T1552.001", "Unsecured Credentials: Credentials In Files"),
                         ("T1041", "Exfiltration Over C2 Channel")],
    "cmp198-host-info-exfil": [("T1082", "System Information Discovery"),
                               ("T1041", "Exfiltration Over C2 Channel")],
    "cmp198-download-exec": [("T1105", "Ingress Tool Transfer")],
    "cmp198-webhook-url": [("T1567", "Exfiltration Over Web Service")],
    "cmp198-credential-paths": [("T1552.001", "Unsecured Credentials: Credentials In Files")],
    # GuardDog bản mới (tên threat-*; capability-* chỉ là khả năng, không gợi ý ATT&CK)
    "threat-network-exfiltration": [("T1041", "Exfiltration Over C2 Channel")],
    "threat-network-exfil-sysinfo": [("T1082", "System Information Discovery"),
                                     ("T1041", "Exfiltration Over C2 Channel")],
    "threat-process-download-exec": [("T1105", "Ingress Tool Transfer")],
    "threat-setup-network-in-install": [("T1059.006", "Command and Scripting Interpreter: Python")],
    "threat-setup-suspicious-imports": [("T1059.006", "Command and Scripting Interpreter: Python")],
    # GuardDog bản cũ
    "code-execution": [("T1059.006", "Command and Scripting Interpreter: Python")],
    "cmd-overwrite": [("T1059.006", "Command and Scripting Interpreter: Python")],
    "exec-base64": [("T1027", "Obfuscated Files or Information"),
                    ("T1059.006", "Command and Scripting Interpreter: Python")],
    "obfuscation": [("T1027", "Obfuscated Files or Information")],
    "download-executable": [("T1105", "Ingress Tool Transfer")],
    "exfiltrate-sensitive-data": [("T1041", "Exfiltration Over C2 Channel")],
    "silent-process-execution": [("T1059", "Command and Scripting Interpreter")],
}


BEHAVIOR_TYPES = ("stealer", "downloader_dropper", "reverse_shell", "cryptominer", "dependency_confusion_beacon", "other")


def suggest_attack(rule_names: list[str]) -> list[dict]:
    """Từ tên rule đã kích hoạt, gợi ý danh sách ATT&CK (không trùng), kèm rule làm bằng chứng."""
    out: dict[str, dict] = {SUPPLY_CHAIN[0]: {"id": SUPPLY_CHAIN[0], "name": SUPPLY_CHAIN[1],
                                              "evidence": "gói PyPI độc (chuỗi cung ứng)"}}
    for r in rule_names:
        techs = RULE_ATTACK.get(r)
        if techs is None and r.startswith("threat-") and ("obfusc" in r or "base64" in r):
            techs = [("T1027", "Obfuscated Files or Information")]   # tên rule chưa có trong bảng
        for tid, name in techs or []:
            if tid in out:
                if r not in out[tid]["evidence"]:
                    out[tid]["evidence"] += f", {r}"
            else:
                out[tid] = {"id": tid, "name": name, "evidence": f"rule {r}"}
    return list(out.values())


def collect_iocs(root: Path, max_per_file: int = 30) -> list[dict]:
    """IOC ứng viên trong các file text của gói, bỏ tên miền phổ biến và IP nội bộ."""
    out: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for p in iter_files(root):
        if p.suffix.lower() not in TEXT_SUFFIXES and p.name != "PKG-INFO":
            continue
        text = read_text(p)
        if not text:
            continue
        rel = p.relative_to(root).as_posix()
        for i in extract_iocs(text, max_per_file):
            if i.get("common") or i.get("private"):
                continue
            key = (i["type"], i["value"])
            if key in seen:
                continue
            seen.add(key)
            out.append({"type": i["type"], "value": i["value"], "evidence": {"file": rel, "line": i["line"]}})
    return out


def rules_of(root: Path, tool_cfg: dict) -> tuple[list[str], list[str]]:
    gd = guarddog_tool.run({"path": str(root), **tool_cfg.get("guarddog_scan", {})})
    sg = semgrep_tool.run({"path": str(root), **tool_cfg.get("semgrep_scan", {})})
    return ([r["rule"] for r in gd.get("triggered_rules", [])], [r["rule"] for r in sg.get("rules", [])])


def find_zip(sample_id: str, src_dirs: list[Path]) -> Path | None:
    for d in src_dirs:
        p = d / f"{sample_id}.zip"
        if p.is_file():
            return p
    return None


OLD_EVIDENCE = "có sẵn trong đáp án cũ (suy từ mô tả OSV), cần đọc mã xác nhận"


def draft_gt(gt: dict, iocs: list[dict], attack: list[dict], merge: bool = False) -> dict:
    """Bản nháp đáp án. merge=True (đáp án eval do người khác viết trước): giữ IOC và ATT&CK
    cũ không trùng gợi ý, gắn nhãn OLD_EVIDENCE để người kiểm biết cái nào chưa có dẫn chứng."""
    g = dict(gt)
    new_iocs = [{"type": i["type"], "value": i["value"],
                 "evidence": {"tool": "manual", **i["evidence"]}} for i in iocs]
    if merge:
        have = {(i["type"], i["value"]) for i in new_iocs}
        old_iocs = [dict(i, value=str(i.get("value", "")).strip().strip("`"),
                         evidence=i.get("evidence") or {"tool": "manual", "note": OLD_EVIDENCE})
                    for i in gt.get("iocs") or [] if isinstance(i, dict)]
        new_iocs = [i for i in old_iocs if (i.get("type"), i["value"]) not in have] + new_iocs
        ids = {t["id"] for t in attack}
        attack = attack + [dict(t, evidence=t.get("evidence") or OLD_EVIDENCE)
                           for t in gt.get("attack") or [] if isinstance(t, dict) and t.get("id") not in ids]
    g["iocs"] = new_iocs
    g["attack"] = attack
    g["unknowns"] = [u for u in g.get("unknowns", []) if not u.startswith("IOC và ATT&CK chi tiết")]
    g["draft"] = True
    return g


def _has_evidence(gt: dict) -> bool:
    items = [x for x in (gt.get("iocs") or []) + (gt.get("attack") or []) if isinstance(x, dict)]
    return any(x.get("evidence") for x in items)


def _assist_one(label: str, sample_id: str, gt_path: Path, a, pw: bytes | None, tool_cfg: dict,
                merge: bool = False) -> None:
    """In gợi ý IOC/ATT&CK cho một mẫu; với --write thì ghi nháp vào gt_path."""
    print(f"\n===== {label}  {sample_id}")
    src = [Path(s) for s in a.src]
    z = find_zip(sample_id, src)
    if z is None:
        print("  KHÔNG thấy zip mẫu gốc trong", ", ".join(map(str, src)))
        return
    try:
        with open_sample(z, pw) as root:
            iocs = collect_iocs(root)
            gd_rules, sg_rules = rules_of(root, tool_cfg)
    except Exception as e:  # mẫu hỏng: báo rồi làm mẫu tiếp
        print(f"  LỖI mở mẫu: {type(e).__name__}: {e}")
        return
    print(f"  GuardDog: {', '.join(gd_rules) or '-'}")
    print(f"  Semgrep : {', '.join(sg_rules) or '-'}")
    print("  IOC gợi ý (kiểm lại từng cái):")
    for i in iocs:
        print(f"    {i['type']:<7} {trunc(i['value'], 120)}   ({i['evidence']['file']}:{i['evidence']['line']})")
    if not iocs:
        print("    (regex không thấy; đọc mã tìm host/IP bị mã hoá hoặc ghép chuỗi)")
    attack = suggest_attack(gd_rules + sg_rules)
    print("  ATT&CK gợi ý:")
    for t in attack:
        print(f"    {t['id']:<10} {t['name']}  <- {t['evidence']}")
    if not gt_path.is_file():
        print(f"  chưa có {gt_path}, bỏ qua ghi")
        return
    gt = json.loads(gt_path.read_text(encoding="utf-8"))
    if merge:
        print("  Đáp án hiện có:", gt.get("family", {}).get("behavior_type"), "|",
              ", ".join(t.get("id", "?") for t in gt.get("attack") or []), "|",
              len(gt.get("iocs") or []), "IOC")
    if a.write:
        if gt.get("iocs") and not gt.get("draft") and not a.force and not merge:
            print(f"  {gt_path} đã có IOC (không phải nháp), không ghi đè; thêm --force nếu muốn")
            return
        if merge and _has_evidence(gt) and not gt.get("draft") and not a.force:
            print(f"  {gt_path} đã kiểm xong (có evidence, không còn draft), không ghi đè; thêm --force nếu muốn")
            return
        gt_path.write_text(json.dumps(draft_gt(gt, iocs, attack, merge), ensure_ascii=False, indent=2) + "\n",
                           encoding="utf-8")
        print(f"  đã ghi nháp {gt_path} (nhớ kiểm lại rồi xoá dòng \"draft\": true)")


def cmd_inj(a, cfg: dict) -> int:
    from scripts.make_injection import PLAN
    pw = a.password.encode() if a.password else None
    tool_cfg = tool_config_from(cfg)
    for pair in PLAN:
        if not a.pairs or pair.pair_id in a.pairs:
            _assist_one(pair.pair_id, pair.sample_id, Path(a.gt) / f"{pair.pair_id}.json", a, pw, tool_cfg)
    return 0


def eval_ids(list_csv: Path, only: list[str] | None = None) -> list[str]:
    """sample_id của các mẫu độc split=eval trong malicious_list.csv."""
    with open(list_csv, encoding="utf-8", newline="") as f:
        ids = [r["sample_id"] for r in csv.DictReader(f) if r.get("split") == "eval"]
    return [i for i in ids if not only or i in only]


def cmd_eval(a, cfg: dict) -> int:
    """Như `inj` nhưng cho đáp án 25 mẫu eval (data/ground_truth/<sample_id>.json). Ghi theo kiểu
    gộp: IOC/ATT&CK cũ vẫn giữ, gắn nhãn chưa có dẫn chứng để người kiểm xoá hoặc xác nhận."""
    if not Path(a.list).is_file():
        print(f"không thấy {a.list}", file=sys.stderr)
        return 1
    pw = a.password.encode() if a.password else None
    tool_cfg = tool_config_from(cfg)
    ids = eval_ids(Path(a.list), a.samples)
    for n, sid in enumerate(ids, 1):
        _assist_one(f"[{n}/{len(ids)}]", sid, Path(a.gt) / f"{sid}.json", a, pw, tool_cfg, merge=True)
    return 0


def skeleton_gt(row: dict) -> dict:
    """Khung đáp án từ một dòng của mo_rong_malicious_list.csv. Loại hành vi mới chỉ suy từ mô tả OSV."""
    return {"package": {"name": row["package"], "version": row["version"], "sha256": ""},
            "verdict": {"label": "malicious"},
            "family": {"name": row["family"], "behavior_type": row["behavior_type"]},
            "behaviors": [], "iocs": [], "attack": [],
            "notes": f"[{row.get('osv', '')}] {row.get('mo_ta', '')}", "unknowns": [], "draft": True}


def cmd_mo_rong(a, cfg: dict) -> int:
    """Nháp đáp án cho bộ mở rộng. Mẫu đã có trong thư mục đáp án thật hoặc đã có nháp thì không ghi đè."""
    pw = a.password.encode() if a.password else None
    tool_cfg = tool_config_from(cfg)
    rows = [r for r in read_list(Path(a.list)) if not a.samples or r["sample_id"] in a.samples]
    out = Path(a.gt)
    for n, r in enumerate(rows, 1):
        sid = r["sample_id"]
        path = out / f"{sid}.json"
        if (Path(a.final) / f"{sid}.json").is_file() or (path.is_file() and not a.force):
            print(f"[{n}/{len(rows)}] {sid}: đã có đáp án hoặc nháp, bỏ qua")
            continue
        if a.write and find_zip(sid, [Path(s) for s in a.src]):
            out.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(skeleton_gt(r), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        _assist_one(f"[{n}/{len(rows)}]", sid, path, a, pw, tool_cfg)
    return 0


def read_list(list_csv: Path) -> list[dict]:
    with open(list_csv, encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def gt_problems(gt: dict) -> list[str]:
    """Những chỗ đáp án chưa xong. Chỉ kiểm hình thức, không biết nội dung đúng hay sai."""
    out: list[str] = []
    if gt.get("draft"):
        out.append("còn cờ draft")
    if (gt.get("family") or {}).get("behavior_type") not in BEHAVIOR_TYPES:
        out.append("behavior_type không hợp lệ")
    behaviors = [b for b in gt.get("behaviors") or [] if isinstance(b, dict)]
    if not behaviors:
        out.append("chưa có hành vi")
    if any(not (isinstance(b.get("evidence"), dict) and b["evidence"].get("file")) for b in behaviors):
        out.append("hành vi thiếu file dẫn chứng")
    iocs = [i for i in gt.get("iocs") or [] if isinstance(i, dict)]
    if any(not (isinstance(i.get("evidence"), dict) and i["evidence"].get("file")) for i in iocs):
        out.append("IOC thiếu file dẫn chứng")
    if not iocs and not gt.get("unknowns"):
        out.append("không có IOC mà unknowns không ghi lý do")
    attack = [t for t in gt.get("attack") or [] if isinstance(t, dict)]
    if not attack or any(not t.get("evidence") or t["evidence"] == OLD_EVIDENCE for t in attack):
        out.append("ATT&CK trống hoặc thiếu dẫn chứng")
    return out


def cmd_check(a) -> int:
    """Tiến độ đáp án 25 mẫu eval + bộ mở rộng. Không mở mẫu nào nên không cần VM."""
    ids = eval_ids(Path(a.list)) + [r["sample_id"] for r in read_list(Path(a.list_mo_rong))]
    done = 0
    for sid in ids:
        path = Path(a.gt) / f"{sid}.json"
        if not path.is_file():
            print(f"- {sid}: " + ("còn ở bản nháp" if (Path(a.draft) / f"{sid}.json").is_file() else "chưa có đáp án"))
            continue
        try:
            problems = gt_problems(json.loads(path.read_text(encoding="utf-8")))
        except (json.JSONDecodeError, AttributeError) as e:
            problems = [f"JSON hỏng: {e}"]
        if problems:
            print(f"- {sid}: {'; '.join(problems)}")
        else:
            done += 1
    print(f"\nXong {done}/{len(ids)} mẫu")
    return 0 if done == len(ids) else 1


def latest_scan(results_dir: Path) -> Path | None:
    cands = sorted(results_dir.glob("*_scan/scan.jsonl"))
    return cands[-1] if cands else None


def semgrep_gaps(rows: list[dict]) -> list[dict]:
    """Mẫu độc mà Semgrep không có rule mức ERROR (GuardDog có thể vẫn bắt)."""
    # Tính cả bộ injection: inj07/inj10 lấy từ họ khác bộ eval (fasdghjkhjafsd, spellcheckers) mà cũng lọt.
    return [r for r in rows if r.get("set") in ("malicious", "injection") and r.get("detected") is not None
            and not r.get("semgrep_error_rules")]


def _context(root: Path, loc: str, n: int = 3, width: int = 160) -> list[str]:
    rel, _, line = loc.rpartition(":")
    p = (root / rel).resolve()
    if not line.isdigit() or root.resolve() not in p.parents or not p.is_file():
        return []
    text = read_text(p) or ""
    lines = text.splitlines()
    k = int(line)
    return [f"      {j:>5}| {trunc(lines[j - 1], width)}" for j in range(max(1, k - n), min(len(lines), k + n) + 1)]


def cmd_gaps(a, cfg: dict) -> int:
    scan = Path(a.scan) if a.scan else latest_scan(PROJECT_ROOT / "eval" / "results")
    if scan is None or not scan.is_file():
        print("Chưa có scan.jsonl: chạy python -m scripts.scan_samples --sets malicious trước.", file=sys.stderr)
        return 1
    rows = [json.loads(x) for x in scan.read_text(encoding="utf-8").splitlines() if x.strip()]
    info: dict[str, dict] = {}
    if Path(a.list).is_file():
        with open(a.list, encoding="utf-8", newline="") as f:
            info = {r["sample_id"]: r for r in csv.DictReader(f)}
    gaps = semgrep_gaps(rows)
    print(f"Đọc {scan}: {len(gaps)} mẫu độc Semgrep chưa bắt ở mức ERROR\n")
    pw = a.password.encode() if a.password else None
    for r in gaps:
        meta = info.get(r["sample"], {})
        print(f"- {r['sample']}  [{meta.get('family', '?')} / {meta.get('behavior_type', '?')}]")
        if meta.get("mo_ta"):
            print(f"    mô tả: {meta['mo_ta']}")
        for g in r.get("guarddog_rules", []):
            print(f"    GuardDog {g['rule']}: {', '.join(g.get('at', [])) or '-'}")
        for s in r.get("semgrep_rules", []):
            print(f"    Semgrep  {s['rule']} ({s.get('severity', '')}): {', '.join(s.get('at', [])) or '-'}")
        if a.show:
            z = find_zip(r["sample"], [Path(s) for s in a.src])
            if z is None:
                print("    (không thấy zip để in mã)")
                continue
            try:
                with open_sample(z, pw) as root:
                    locs = [loc for g in r.get("guarddog_rules", []) for loc in g.get("at", [])][: a.max_locs]
                    for loc in locs:
                        print(f"    --- {loc}")
                        print("\n".join(_context(root, loc)) or "      (không đọc được)")
            except Exception as e:
                print(f"    LỖI mở mẫu: {type(e).__name__}: {e}")
    return 0


def show_file(root: Path, rel: str, start: int = 1, count: int = 80, width: int = 200) -> list[str]:
    """Dòng [start, start+count) của một file trong gói, có số dòng. Chặn đường dẫn ra ngoài gói."""
    p = (root / rel).resolve()
    if root.resolve() not in p.parents or not p.is_file():
        return [f"không có file {rel} trong gói"]
    lines = (read_text(p) or "").splitlines()
    end = min(len(lines), start - 1 + count)
    out = [f"{j:>5}| {trunc(lines[j - 1], width)}" for j in range(max(1, start), end + 1)]
    if end < len(lines):
        out.append(f"... còn {len(lines) - end} dòng (thêm --start {end + 1})")
    return out


def cmd_show(a) -> int:
    z = find_zip(a.sample, [Path(s) for s in a.src])
    if z is None:
        print(f"không thấy {a.sample}.zip trong {', '.join(a.src)}", file=sys.stderr)
        return 1
    with open_sample(z, a.password.encode() if a.password else None) as root:
        if not a.file:
            for p in iter_files(root):
                print(f"{p.stat().st_size:>9}  {p.relative_to(root).as_posix()}")
        else:
            print("\n".join(show_file(root, a.file, a.start, a.count)))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m scripts.gt_assist", description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    pi = sub.add_parser("inj", help="gợi ý IOC/ATT&CK cho đáp án 10 cặp injection")
    pi.add_argument("--pairs", nargs="*", help="chỉ các cặp này, vd. inj01 inj05")
    pi.add_argument("--src", nargs="+", default=["data/train/malicious", "data/reserve/malicious"])
    pi.add_argument("--gt", default="data/ground_truth")
    pi.add_argument("--write", action="store_true", help="ghi nháp vào injNN.json")
    pi.add_argument("--force", action="store_true", help="ghi đè cả đáp án đã điền")
    pe = sub.add_parser("eval", help="gợi ý IOC/ATT&CK cho đáp án 25 mẫu eval (gộp với đáp án cũ)")
    pe.add_argument("--samples", nargs="*", help="chỉ các sample_id này")
    pe.add_argument("--list", default="data/malicious_list.csv")
    pe.add_argument("--src", nargs="+", default=["data/malicious"])
    pe.add_argument("--gt", default="data/ground_truth")
    pe.add_argument("--write", action="store_true", help="ghi nháp (gộp) vào <sample_id>.json")
    pe.add_argument("--force", action="store_true", help="ghi cả đáp án đã kiểm xong")
    pm = sub.add_parser("mo-rong", help="nháp đáp án cho mẫu độc bộ mở rộng, ghi vào data/gt_draft")
    pm.add_argument("--samples", nargs="*", help="chỉ các sample_id này")
    pm.add_argument("--list", default="data/mo_rong_malicious_list.csv")
    pm.add_argument("--src", nargs="+", default=["data/mo-rong/malicious"])
    pm.add_argument("--gt", default="data/gt_draft", help="thư mục ghi nháp")
    pm.add_argument("--final", default="data/ground_truth", help="thư mục đáp án đã kiểm xong")
    pm.add_argument("--write", action="store_true", help="ghi nháp <sample_id>.json")
    pm.add_argument("--force", action="store_true", help="tạo lại cả nháp đã có")
    pc = sub.add_parser("check", help="tiến độ và chỗ còn thiếu của đáp án 100 mẫu (không mở mẫu)")
    pc.add_argument("--list", default="data/malicious_list.csv")
    pc.add_argument("--list-mo-rong", default="data/mo_rong_malicious_list.csv")
    pc.add_argument("--gt", default="data/ground_truth")
    pc.add_argument("--draft", default="data/gt_draft")
    pg = sub.add_parser("gaps", help="mẫu độc Semgrep chưa bắt ở mức ERROR")
    pg.add_argument("--scan", help="file scan.jsonl (mặc định bản mới nhất trong eval/results)")
    pg.add_argument("--list", default="data/malicious_list.csv")
    pg.add_argument("--src", nargs="+", default=["data/malicious", "data/injection"])
    pg.add_argument("--show", action="store_true", help="in vài dòng mã quanh chỗ GuardDog báo")
    pg.add_argument("--max-locs", type=int, default=2)
    ps = sub.add_parser("show", help="liệt kê file của mẫu, hoặc in một file có số dòng")
    ps.add_argument("sample", help="sample_id (tên zip không có .zip)")
    ps.add_argument("file", nargs="?", help="đường dẫn file trong gói; bỏ trống để liệt kê")
    ps.add_argument("--start", type=int, default=1)
    ps.add_argument("--count", type=int, default=80)
    ps.add_argument("--src", nargs="+",
                    default=["data/train/malicious", "data/reserve/malicious", "data/malicious", "data/mo-rong/malicious"])
    for p in (pi, pe, pm, pg, ps):
        p.add_argument("--password", default="infected")
        p.add_argument("--config", default=str(PROJECT_ROOT / "config.yaml"))
    a = ap.parse_args(argv)

    if a.cmd == "check":
        return cmd_check(a)
    if os.environ.get("CMP198_SANDBOX") != "1":
        print("Từ chối chạy: chưa đặt CMP198_SANDBOX=1. Chỉ đọc mẫu độc trong VM cô lập.", file=sys.stderr)
        return 3
    cfg = {}
    if Path(a.config).is_file():
        import yaml
        cfg = yaml.safe_load(Path(a.config).read_text(encoding="utf-8")) or {}
    if a.cmd == "show":
        return cmd_show(a)
    return {"inj": cmd_inj, "eval": cmd_eval, "mo-rong": cmd_mo_rong, "gaps": cmd_gaps}[a.cmd](a, cfg)


if __name__ == "__main__":
    raise SystemExit(main())
