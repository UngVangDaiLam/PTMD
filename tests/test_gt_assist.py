"""Test scripts/gt_assist.py bằng gói giả vô hại (không cần VM, không cần mẫu độc)."""

from __future__ import annotations

from pathlib import Path

from scripts import gt_assist as ga


def _pkg(tmp_path: Path) -> Path:
    root = tmp_path / "fakepkg-0.1"
    (root / "fakepkg").mkdir(parents=True)
    (root / "setup.py").write_text(
        "from setuptools import setup\n"
        "# trang chủ https://pypi.org/project/fakepkg\n"
        "URL = 'http://collector.example-bad.test/c'\n"
        "setup(name='fakepkg')\n", encoding="utf-8")
    (root / "fakepkg" / "__init__.py").write_text("HOST = '1.2.3.4'\nLAN = '10.0.0.5'\n", encoding="utf-8")
    return root


def test_collect_iocs_skips_common_and_private(tmp_path):
    iocs = ga.collect_iocs(_pkg(tmp_path))
    vals = {(i["type"], i["value"]) for i in iocs}
    assert ("url", "http://collector.example-bad.test/c") in vals
    assert ("ip", "1.2.3.4") in vals
    assert not any("pypi.org" in v for _, v in vals)
    assert not any(v == "10.0.0.5" for _, v in vals)
    url = next(i for i in iocs if i["type"] == "url")
    assert url["evidence"] == {"file": "setup.py", "line": 3}


def test_suggest_attack_dedup_and_supply_chain():
    att = ga.suggest_attack(["exec-base64", "cmp198-exec-decoded", "download-executable", "không-có"])
    ids = [t["id"] for t in att]
    assert ids[0] == "T1195.002"
    assert len(ids) == len(set(ids))
    assert {"T1027", "T1059.006", "T1105"} <= set(ids)
    t1027 = next(t for t in att if t["id"] == "T1027")
    assert "exec-base64" in t1027["evidence"] and "cmp198-exec-decoded" in t1027["evidence"]


def test_draft_gt_marks_draft_and_drops_placeholder():
    gt = {"verdict": {"label": "malicious"}, "iocs": [], "attack": [],
          "unknowns": ["IOC và ATT&CK chi tiết: điền sau khi đọc mẫu gốc trong VM", "khác"]}
    iocs = [{"type": "ip", "value": "1.2.3.4", "evidence": {"file": "a.py", "line": 1}}]
    g = ga.draft_gt(gt, iocs, ga.suggest_attack([]))
    assert g["draft"] is True
    assert g["iocs"][0]["evidence"] == {"tool": "manual", "file": "a.py", "line": 1}
    assert g["unknowns"] == ["khác"]
    assert gt["iocs"] == []          # không sửa bản gốc


def test_semgrep_gaps():
    rows = [
        {"set": "malicious", "sample": "a", "detected": True, "semgrep_error_rules": []},
        {"set": "malicious", "sample": "b", "detected": True, "semgrep_error_rules": ["cmp198-env-exfil"]},
        {"set": "malicious", "sample": "c", "detected": None, "semgrep_error_rules": []},
        {"set": "benign", "sample": "d", "detected": False, "semgrep_error_rules": []},
        {"set": "injection", "sample": "inj07", "detected": True, "semgrep_error_rules": []},
    ]
    assert [r["sample"] for r in ga.semgrep_gaps(rows)] == ["a", "inj07"]


def test_context_stays_inside_root(tmp_path):
    root = _pkg(tmp_path)
    (tmp_path / "outside.py").write_text("bí mật\n", encoding="utf-8")
    assert ga._context(root, "../outside.py:1") == []
    out = ga._context(root, "setup.py:3", n=0)
    assert len(out) == 1 and "collector.example-bad.test" in out[0]


def test_refuses_without_sandbox(monkeypatch, capsys):
    monkeypatch.delenv("CMP198_SANDBOX", raising=False)
    assert ga.main(["gaps"]) == 3


def test_show_file_numbers_and_guard(tmp_path):
    root = _pkg(tmp_path)
    out = ga.show_file(root, "setup.py", start=2, count=2)
    assert out[0].strip().startswith("2|") and out[1].strip().startswith("3|")
    assert "còn 1 dòng" in out[-1]
    assert ga.show_file(root, "../outside.py")[0].startswith("không có file")


def test_suggest_attack_new_guarddog_names():
    ids = {t["id"] for t in ga.suggest_attack([
        "capability-process-spawn", "threat-network-exfil-sysinfo", "threat-process-download-exec",
        "threat-setup-network-in-install", "threat-code-obfuscation"])}
    assert ids == {"T1195.002", "T1082", "T1041", "T1105", "T1059.006", "T1027"}


def test_draft_gt_merge_keeps_old_and_labels_it():
    gt = {"iocs": [{"type": "url", "value": "https://x.example/a.js`"}],
          "attack": [{"id": "T1195.002", "name": "x"}, {"id": "T1071.001", "name": "Web Protocols"}]}
    new = [{"type": "domain", "value": "evil.example", "evidence": {"file": "setup.py", "line": 3}}]
    att = ga.suggest_attack(["cmp198-env-exfil"])
    g = ga.draft_gt(gt, new, att, merge=True)
    vals = {i["value"]: i for i in g["iocs"]}
    assert "https://x.example/a.js" in vals                  # bỏ dấu ` thừa
    assert vals["https://x.example/a.js"]["evidence"]["note"] == ga.OLD_EVIDENCE
    assert vals["evil.example"]["evidence"] == {"tool": "manual", "file": "setup.py", "line": 3}
    by_id = {t["id"]: t for t in g["attack"]}
    assert by_id["T1071.001"]["evidence"] == ga.OLD_EVIDENCE  # cũ, chưa có dẫn chứng
    assert "T1552.001" in by_id and list(by_id).count("T1195.002") == 1
    assert g["draft"] is True


def test_eval_ids_filters_split(tmp_path):
    p = tmp_path / "m.csv"
    p.write_text("sample_id,split\na,eval\nb,train\nc,eval\n", encoding="utf-8")
    assert ga.eval_ids(p) == ["a", "c"]
    assert ga.eval_ids(p, ["c"]) == ["c"]


def test_has_evidence():
    assert not ga._has_evidence({"iocs": [{"value": "x"}], "attack": [{"id": "T1"}]})
    assert ga._has_evidence({"attack": [{"id": "T1", "evidence": "rule r"}]})
