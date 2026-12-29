"""Test eval.yara_sweep bằng gói giả vô hại."""

from __future__ import annotations

import json
import zipfile

import pytest

from eval import yara_sweep as ys

pytest.importorskip("yara")


def _rule(name, s):
    return f'rule {name} {{ strings: $a = "{s}" condition: $a }}'


@pytest.fixture
def results(tmp_path):
    rows = []

    def add(sid, set_, code, rule="", run=1, **kw):
        p = tmp_path / f"{sid}.zip"
        with zipfile.ZipFile(p, "w") as z:
            z.writestr("p/setup.py", code)
        rows.append({"run": run, "set": set_, "sample": sid, "file": str(p), "ok": True, "seconds": 100,
                     "report": {"yara_rule": rule}, **kw})

    add("m1", "malicious", "AAA_marker", _rule("r1", "AAA_marker"))
    add("m2", "malicious", "AAA_marker v2", _rule("r2", "v2"))
    add("m3", "malicious", "CCC", _rule("r3", "import os"))         # luật quá rộng, không khớp cả gói nguồn
    add("b1", "benign", "import os")
    add("b2", "benign", "print(1)", "rule hỏng {")
    add("i1", "injection", "AAA_marker", _rule("r9", "AAA_marker"))
    add("m1", "malicious", "x", _rule("r8", "print"), run=2)
    d = tmp_path / "res"
    d.mkdir()
    (d / "results.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    return d


def test_sweep_excludes_own_package(results):
    s = ys.collect([results], 1)
    assert set(s) == {"m1", "m2", "m3", "b1", "b2"}
    sw = ys.sweep(s, None)
    assert list(sw["bad_rules"]) == ["b2"] and not sw["errors"]
    an = ys.analyze(s, sw, {"m1": "f", "m2": "f", "m3": "g"})
    by = {r["source"]: r for r in an["rows"]}
    assert (by["m1"]["kin_hit"], by["m1"]["kin_total"], by["m1"]["other_hit"]) == (1, 1, 1)
    assert by["m2"]["other_hit"] == 0 and not by["m3"]["self"] and by["m3"]["false_positives"] == ["b1"]
    # m2 bị luật của m1 bắt; m1 chỉ khớp luật của chính nó nên không tính
    assert an["caught_by_others"] == 1 and (an["has_kin_caught"], an["has_kin"]) == (1, 2) and an["benign_hit"] == ["b1"]


def test_main_needs_sandbox_and_writes_report(results, tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("CMP198_SANDBOX", raising=False)
    assert ys.main([str(results)]) == 3
    monkeypatch.setenv("CMP198_SANDBOX", "1")
    assert ys.main([str(results), "--gt", str(tmp_path / "none")]) == 0
    assert "1/3 (33%)" in (results / "yara-sweep.md").read_text(encoding="utf-8")
    with pytest.raises(ValueError):
        ys.collect([results, results], 1)


def test_families_from_lists_and_ground_truth(tmp_path):
    (tmp_path / "l.csv").write_text("sample_id,family\na,f1\nb,f2\n", encoding="utf-8")
    (tmp_path / "gt").mkdir()
    (tmp_path / "gt" / "b.json").write_text('{"family": {"name": "f3"}}', encoding="utf-8")
    assert ys.load_families(tmp_path / "gt", [tmp_path / "l.csv"]) == {"a": "f1", "b": "f3"}
