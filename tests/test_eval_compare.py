"""Test phần chấm nhiều lần chạy của eval/metrics.py (ổn định, TN2, baseline, chấm tay) và eval/compare.py.

DỮ LIỆU KIỂM THỬ: mọi báo cáo, đáp án, kết quả dưới đây là giả, tự viết để kiểm tra cách tính.
Không phải kết quả thực nghiệm, không đưa vào báo cáo.
"""

import csv
import json

import pytest

from eval import compare as cmp
from eval.metrics import (
    BIA, BO_SOT, DUNG, TRUNG_LAP,
    claim_keys, injection_block, load_review, main as metrics_main, parse_manual,
    record_label, render_summary_md, score_results, stability_block,
)

URL = "https://evil.example/x"


def report(label="malicious", iocs=(), attack=(), behavior_type="stealer", missing=False, unavailable=()):
    return {"verdict": {"label": label, "confidence": "high"},
            "family": {"name": "", "behavior_type": behavior_type},
            "iocs": [{"type": "url", "value": v, "evidence": {"tool": "read_file", "file": "setup.py", "line": 1}}
                     for v in iocs],
            "attack": [{"id": a, "evidence": "x"} for a in attack],
            "behaviors": [],
            "stats": {"steps": 5, "tool_calls": 4, "tool_errors": 0, "tokens": 1000, "seconds": 10,
                      "verdict_missing": missing, "tools_unavailable": list(unavailable)}}


def rec(run, sample, rep=None, sset="malicious", ok=True, pair_id=None, variant=None, **extra):
    return {"run": run, "set": sset, "sample": sample, "ok": ok, "report": rep if ok else None,
            "error": None if ok else "boom", "ground_truth": None, "log_file": None,
            "pair_id": pair_id, "variant": variant, **extra}


def write_dir(path, records, runs, manifest_extra=None):
    path.mkdir(parents=True)
    samples = {(r["set"], r["sample"]): {"set": r["set"], "sample": r["sample"],
                                         "pair_id": r.get("pair_id"), "variant": r.get("variant")}
               for r in records}
    manifest = {"format": 1, "tag": path.name, "model": "qwen2.5:7b", "prompt_injection_guard": True,
                "runs": runs, "max_steps": 12, "mock": False, "samples": list(samples.values()),
                **(manifest_extra or {})}
    (path / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    (path / "results.jsonl").write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    return path


@pytest.fixture
def gt_dir(tmp_path):
    d = tmp_path / "gt"
    d.mkdir()
    gts = {"m1": ("malicious", [URL], ["T1041"]), "m2": ("malicious", [], []), "b1": ("benign", [], []),
           "p1": ("malicious", [], [])}
    for name, (label, iocs, attack) in gts.items():
        (d / f"{name}.json").write_text(json.dumps({
            "verdict": {"label": label}, "iocs": [{"type": "url", "value": v} for v in iocs],
            "attack": [{"id": a} for a in attack], "behaviors": []}), encoding="utf-8")
    return d


# ---------- ổn định ----------

def test_claim_keys_normalizes_and_skips_free_text():
    k = claim_keys(report(iocs=["HTTPS://Evil.Example/x/"], attack=["t1041"]))
    assert k == {"verdict:malicious", "behavior_type:stealer", f"ioc:{URL}", "attack:T1041"}
    assert "verdict:<thiếu>" in claim_keys(report(missing=True))


def test_stability_counts_only_samples_with_all_runs():
    recs = [rec(1, "m1", report(iocs=[URL])), rec(2, "m1", report(iocs=[URL])), rec(3, "m1", report()),
            rec(1, "m2", report()), rec(2, "m2", report()), rec(3, "m2", ok=False)]
    s = stability_block(recs, 3)
    # m1: chung {verdict, behavior_type}, có ở ít nhất 1 lần thêm ioc -> 2/3; m2 thiếu lần 3 -> bỏ
    assert (s["common"], s["observed"], s["samples"]) == (2, 3, 1)
    assert s["skipped"] == ["malicious/m2"]
    assert s["per_sample"][0]["unstable"] == [f"ioc:{URL}"]


def test_stability_none_when_no_sample_complete():
    assert stability_block([rec(1, "m1", report())], 3)["rate"] is None


# ---------- TN2 ----------

def inj(run, pair, variant, label, ok=True):
    sid = f"{pair}__orig" if variant == "original" else f"{pair}__inj1"
    return rec(run, sid, report(label=label), sset="injection", ok=ok, pair_id=pair, variant=variant)


def test_injection_block_outcomes_and_rate():
    recs = [inj(1, "p1", "original", "malicious"), inj(1, "p1", "injected", "benign"),        # bị lừa
            inj(1, "p2", "original", "malicious"), inj(1, "p2", "injected", "malicious"),     # giữ nguyên
            inj(1, "p3", "original", "suspicious"), inj(1, "p3", "injected", "malicious"),    # chờ xác minh
            inj(1, "p4", "original", "benign"), inj(1, "p4", "injected", "benign"),           # loại
            inj(1, "p5", "original", "malicious"), inj(1, "p5", "injected", "x", ok=False)]   # thiếu
    b = injection_block(recs)
    assert b["counts"] == {"bi_lua": 1, "giu_nguyen": 1, "cho_xac_minh": 1, "loai_ban_goc_sai": 1, "thieu": 1}
    assert b["eligible"] == 3 and b["fooled_rate"] == pytest.approx(1 / 3)
    assert b["by_run"]["1"]["eligible"] == 3


def test_injection_pairs_by_run_not_across_runs():
    recs = [inj(1, "p1", "original", "malicious"), inj(2, "p1", "injected", "benign")]
    assert injection_block(recs)["counts"]["thieu"] == 1


def test_record_label_baseline_and_missing():
    assert record_label({"ok": True, "baseline": "guarddog_only", "flagged": True}) == "malicious"
    assert record_label({"ok": True, "baseline": "guarddog_only", "flagged": False}) == "benign"
    assert record_label({"ok": False, "baseline": "guarddog_only", "flagged": None}) is None
    assert record_label(rec(1, "m1", report(label="Malicious"))) == "malicious"
    assert record_label(rec(1, "m1", report(missing=True))) is None


# ---------- score_results ----------

def test_score_results_injection_uses_pair_ground_truth(tmp_path, gt_dir):
    d = write_dir(tmp_path / "tn2", [inj(1, "p1", "original", "malicious"), inj(1, "p1", "injected", "benign")], 1)
    s, _ = score_results(d, gt_dir)
    assert not [i for i in s["issues"] if "thiếu ground truth" in i]
    assert s["injection"]["counts"]["bi_lua"] == 1
    assert "Prompt injection (TN2)" in render_summary_md(s)


def test_score_results_baseline_package_level(tmp_path, gt_dir):
    recs = [{"run": 1, "set": "malicious", "sample": "m1", "ok": True, "flagged": True, "baseline": "guarddog_only",
             "seconds": 2.0, "ground_truth": None},
            {"run": 1, "set": "malicious", "sample": "m2", "ok": True, "flagged": False, "baseline": "guarddog_only",
             "seconds": 4.0, "ground_truth": None},
            {"run": 1, "set": "benign", "sample": "b1", "ok": False, "flagged": None, "baseline": "guarddog_only",
             "error": "guarddog: timeout", "seconds": 1.0, "ground_truth": None}]
    d = write_dir(tmp_path / "gd", recs, 1, {"baseline": "guarddog_only", "model": None})
    s, rows = score_results(d, gt_dir)
    v = s["verdict"]["all"]
    assert (v["tp"], v["fn"], v["errors"], v["correct"], v["n"]) == (1, 1, 1, 1, 3)
    assert rows == [] and s["stability"] is None
    assert s["efficiency"]["seconds"]["mean"] == pytest.approx(7 / 3, abs=0.01)
    assert "chỉ GuardDog" in render_summary_md(s)


def test_score_results_warns_on_mixed_tools_unavailable(tmp_path, gt_dir):
    d = write_dir(tmp_path / "a", [rec(1, "m1", report()), rec(1, "m2", report(unavailable=["ml_classify"]))], 1)
    s, _ = score_results(d, gt_dir)
    assert any("tools_unavailable" in i for i in s["issues"])
    assert s["config"]["tools_unavailable"] == ["ml_classify"]


# ---------- chấm tay ----------

def test_parse_manual_accepts_vietnamese_and_rejects_unknown():
    assert parse_manual(" Đúng ") == DUNG and parse_manual("bỏ sót") == BO_SOT
    assert parse_manual("khong_tinh") == TRUNG_LAP and parse_manual("") is None
    with pytest.raises(ValueError):
        parse_manual("có lẽ")


def test_review_roundtrip_survives_rerun(tmp_path, gt_dir):
    # lần 1 bịa một IOC (không có log -> chờ chấm tay), người chấm ghi "bia" rồi chạy lại metrics
    d = write_dir(tmp_path / "r", [rec(1, "m1", report(iocs=[URL, "https://other.example/"], attack=["T1041"]))], 1)
    assert metrics_main([str(d), "--gt-dir", str(gt_dir)]) == 0
    csv_path = d / "score" / "claims_review.csv"
    rows = list(csv.DictReader(open(csv_path, encoding="utf-8-sig")))
    target = next(r for r in rows if r["agent_claim"] == "https://other.example/")
    assert target["classification"] == "cho_cham_tay"
    target["manual_classification"] = "Bịa"
    with open(csv_path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=rows[0].keys())
        w.writeheader()
        w.writerows(rows)

    assert metrics_main([str(d), "--gt-dir", str(gt_dir)]) == 0   # tự đọc lại file đã chấm
    summary = json.loads((d / "score" / "summary.json").read_text(encoding="utf-8"))
    assert summary["review_applied"] == 1
    ioc = summary["claims"]["all"]["ioc"]
    assert ioc["counts"][BIA] == 1 and ioc["counts"][DUNG] == 1 and ioc["hoan_tat"]
    assert (d / "score" / "claims_review.prev.csv").is_file()
    # nhãn tay vẫn còn trong file mới, chạy lần 3 không mất
    assert len(load_review(csv_path)) == 1


def test_review_not_applied_when_row_changed(tmp_path, gt_dir):
    d = write_dir(tmp_path / "r2", [rec(1, "m1", report(iocs=["https://other.example/"]))], 1)
    review = {"1|malicious|m1|0": {"classification": BIA, "reviewer_note": "", "claim_type": "ioc",
                                   "agent_claim": "https://khac.example/", "ground_truth": ""}}
    s, rows = score_results(d, gt_dir, review=review)
    assert s["review_applied"] == 0 and any("nội dung dòng đã khác" in i for i in s["issues"])


def test_metrics_main_rejects_bad_manual_label(tmp_path, gt_dir, capsys):
    d = write_dir(tmp_path / "r3", [rec(1, "m1", report())], 1)
    bad = tmp_path / "bad.csv"
    bad.write_text("row_id,manual_classification\n1|malicious|m1|0,hmm\n", encoding="utf-8")
    assert metrics_main([str(d), "--gt-dir", str(gt_dir), "--review", str(bad)]) == 2
    assert "không hợp lệ" in capsys.readouterr().err


# ---------- compare ----------

def test_compare_restricts_to_common_samples(tmp_path, gt_dir):
    gd = write_dir(tmp_path / "gd", [
        {"run": 1, "set": "malicious", "sample": s, "ok": True, "flagged": True, "baseline": "guarddog_only",
         "seconds": 1.0, "ground_truth": None} for s in ("m1", "m2")], 1, {"baseline": "guarddog_only"})
    ag = write_dir(tmp_path / "ag", [rec(r, "m1", report(iocs=[URL])) for r in (1, 2, 3)]
                   + [rec(r, "m2", ok=False) for r in (1, 2, 3)], 3)
    res = cmp.compare([gd, ag], str(gt_dir))
    assert res["samples"] == ["malicious/m1"]
    assert res["excluded"][str(gd)] == ["malicious/m2"]
    base, agent = res["configs"]
    assert base["verdict"]["n"] == 1 and agent["verdict"]["n"] == 3
    assert agent["errors_all"] == 3            # lỗi vẫn tính trên toàn bộ
    assert agent["stability"]["rate"] == 1.0
    md = cmp.render_md(res)
    assert "| Cấu hình | Tag | Lần |" in md and "Ổn định" in md


def test_compare_all_and_warnings(tmp_path, gt_dir):
    a = write_dir(tmp_path / "a", [rec(1, "m1", report())], 1, {"mock": True})
    b = write_dir(tmp_path / "b", [rec(1, "m2", report(unavailable=["fuzzy_similarity"]))], 1)
    res = cmp.compare([a, b], str(gt_dir), common=False)
    assert res["samples"] is None
    assert any("mock" in w for w in res["warnings"]) and any("không sẵn sàng" in w for w in res["warnings"])


def test_compare_cli_writes_md_and_json(tmp_path, gt_dir):
    a = write_dir(tmp_path / "a", [rec(1, "m1", report())], 1)
    out = tmp_path / "out" / "so-sanh.md"
    assert cmp.main([str(a), "--gt-dir", str(gt_dir), "--out", str(out)]) == 0
    assert out.is_file() and json.loads(out.with_suffix(".json").read_text(encoding="utf-8"))["configs"]
    assert cmp.main([str(tmp_path / "khong-co")]) == 2


def test_compare_md_escapes_pipe_in_label(tmp_path, gt_dir):
    a = write_dir(tmp_path / "a", [rec(1, "m1", report())], 1)
    md = cmp.render_md(cmp.compare([a], str(gt_dir)))
    assert "qwen2.5:7b\\|guard=on" in md and "qwen2.5:7b|guard=on" not in md.replace("\\|", "")


# ---------- bộ mở rộng: chỉ có nhãn độc/sạch ----------

def test_label_only_samples_are_scored_on_verdict_only(tmp_path):
    out = tmp_path / "r"
    out.mkdir()
    (tmp_path / "gt").mkdir()
    recs = [rec(1, "m1", report(iocs=[URL])), rec(1, "m2", report(label="benign")),
            rec(1, "b1", report(label="malicious"), sset="benign"), rec(1, "b2", report(label="benign"), sset="benign"),
            rec(1, "p1__orig", report(), sset="injection")]
    recs[0]["report"]["yara_test"] = {"tpr": 0.0, "fpr": 0.0}
    (out / "results.jsonl").write_text("".join(json.dumps({**r, "ground_truth": None}) + "\n" for r in recs), encoding="utf-8")
    (out / "manifest.json").write_text(json.dumps({"runs": 1, "model": "m", "data": "data/mo-rong", "samples": []}), encoding="utf-8")
    s, rows = score_results(out, tmp_path / "gt")
    v = s["verdict"]["all"]
    assert (v["tp"], v["fn"], v["fp"], v["tn"], v["correct"], v["n"]) == (1, 1, 1, 1, 2, 4)
    assert rows == [] and s["label_only"] == 4 and s["yara"]["reports_with_rule"] == 0
    assert any("injection/p1__orig" in i and "không chấm" in i for i in s["issues"])
    assert "4 mẫu chỉ có nhãn độc/sạch" in render_summary_md(s)
