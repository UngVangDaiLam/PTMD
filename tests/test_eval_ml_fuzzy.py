"""Test scripts/eval_ml_fuzzy.py với ml_classify/fuzzy giả (không cần mô hình, không có mẫu thật)."""

from __future__ import annotations

import io
import json
import tarfile
from pathlib import Path

import pytest

from scripts import eval_ml_fuzzy as e


def make_pkg(dest: Path, name: str, code: str) -> None:
    data = code.encode()
    with tarfile.open(dest / f"{name}.tar.gz", "w:gz") as tf:
        ti = tarfile.TarInfo(f"{name}/setup.py")
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))


@pytest.fixture
def data(tmp_path):
    d = tmp_path / "data"
    for s in ("malicious", "benign"):
        (d / s).mkdir(parents=True)
    make_pkg(d / "malicious", "steal-1.0", "KIND = 'stealer'\n")
    make_pkg(d / "malicious", "shell-1.0", "KIND = 'benign'\n")        # ML đoán nhầm là benign
    make_pkg(d / "benign", "ok-1.0", "KIND = 'benign'\n")
    make_pkg(d / "benign", "noisy-1.0", "KIND = 'stealer'\n")         # gói sạch bị báo nhầm
    (d / "malicious" / "broken-1.0.tar.gz").write_bytes(b"\x1f\x8bnot a tar")
    lst = tmp_path / "list.csv"
    lst.write_text("sample_id,family,behavior_type\n"
                   "steal-1.0,fam_s,stealer\nshell-1.0,fam_r,reverse_shell\n", encoding="utf-8")
    return d, lst


def fake_tools(monkeypatch):
    def kind(inp):
        return next(Path(inp["path"]).rglob("setup.py")).read_text().split("'")[1]

    def ml(inp):
        return {"prediction": kind(inp), "probability": 0.8}

    def fz(inp):
        k = kind(inp)
        if k == "stealer":
            m = {"family": "fam_s", "match_sample": "train-x", "ssdeep_score": 80, "tlsh_distance": 30, "exact": False}
            return {"matches": [m], "families_matched": ["fam_s"]}
        return {"matches": [], "families_matched": []}

    monkeypatch.setattr(e.ml_classify, "run", ml)
    monkeypatch.setattr(e.fuzzy, "run", fz)


def test_run_and_summarize(data, monkeypatch):
    d, lst = data
    fake_tools(monkeypatch)
    rows = e.run_all(["malicious", "benign"], d, e.load_truth(lst), None, log=lambda *_: None)
    by = {r["sample"]: r for r in rows}
    assert by["broken-1.0"]["extract_error"] and by["broken-1.0"]["ml_pred"] is None
    assert by["steal-1.0"]["true_family"] == "fam_s" and by["ok-1.0"]["true_behavior"] == "benign"

    s = e.summarize(rows)
    assert (s["n_malicious"], s["n_benign"], s["ml_errors"]) == (2, 2, 1)
    assert s["ml_mal_recall"] == 0.5          # shell-1.0 bị đoán benign
    assert s["ml_benign_fpr"] == 0.5          # noisy-1.0 bị đoán stealer
    assert s["ml_behavior_acc"] == 0.5        # steal-1.0 và ok-1.0 đúng
    assert s["ml_confusion"]["reverse_shell -> benign"] == 1
    assert s["fz_mal_top_family_correct"] == round(1 / 3, 3)   # mẫu hỏng tính là không khớp
    assert s["fz_benign_fpr"] == 0.5


def test_outputs_have_no_sample_code(data, monkeypatch, tmp_path):
    d, lst = data
    fake_tools(monkeypatch)
    rows = e.run_all(["malicious", "benign"], d, e.load_truth(lst), None, log=lambda *_: None)
    js, md = e.write_outputs(rows, e.summarize(rows), tmp_path / "out")
    text = md.read_text(encoding="utf-8") + js.read_text(encoding="utf-8")
    assert "KIND =" not in text                                 # không chép mã của mẫu
    assert "steal-1.0" in text and "| fam_s (train-x, 80, 30) |" in text
    assert json.loads((tmp_path / "out" / "summary.json").read_text(encoding="utf-8"))["n_benign"] == 2


def test_refuses_outside_vm(monkeypatch):
    monkeypatch.delenv("CMP198_SANDBOX", raising=False)
    assert e.main([]) == 3


def test_real_tools_end_to_end(tmp_path, monkeypatch):
    """Chạy với ml_classify/fuzzy thật trên gói giả (bỏ qua nếu máy thiếu sklearn/ppdeep/tlsh)."""
    pytest.importorskip("sklearn")
    pytest.importorskip("ppdeep")
    pytest.importorskip("tlsh")
    from ml.train import train
    from tools.fuzzy import build_index
    from tests.test_tools import BENIGN_CLIENT, BENIGN_SETUP, STEALER_SETUP, tar_dir, write_pkg

    tr = tmp_path / "train"
    for x in ("malicious", "benign", "ground_truth"):
        (tr / x).mkdir(parents=True)
    for i in range(3):
        n = f"evil-pkg{i}"
        tar_dir(write_pkg(tmp_path / "w" / f"{n}-0.1", {
            "setup.py": STEALER_SETUP.format(name=n, variant=i, token=f"tok{i}" + "A" * 30)}), tr / "malicious" / f"{n}-0.1.tar.gz")
        (tr / "ground_truth" / f"{n}-0.1.json").write_text(json.dumps({"family": {"name": "fam_s", "behavior_type": "stealer"}}))
        g = f"good-lib{i}"
        tar_dir(write_pkg(tmp_path / "w" / f"{g}-1.0", {"setup.py": BENIGN_SETUP.format(name=g),
                                                       f"{g.replace('-', '_')}/client.py": BENIGN_CLIENT}),
                tr / "benign" / f"{g}-1.0.tar.gz")
    model, index = tmp_path / "model.joblib", tmp_path / "idx.json"
    train(tr, model, cv=3)
    build_index(tr / "malicious", tr / "ground_truth", index)

    ev = tmp_path / "eval"
    (ev / "malicious").mkdir(parents=True)
    tar_dir(write_pkg(tmp_path / "w" / "evil-new-0.1", {
        "setup.py": STEALER_SETUP.format(name="evil-new", variant=9, token="tokZ" + "B" * 30)}), ev / "malicious" / "evil-new-0.1.tar.gz")
    rows = e.run_all(["malicious"], ev, {"evil-new-0.1": ("fam_s", "stealer")}, None, model, index, log=lambda *_: None)
    assert rows[0]["ml_pred"] == "stealer"
    assert rows[0]["fz_top"]["family"] == "fam_s"
