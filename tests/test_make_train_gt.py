"""Test scripts/make_train_gt.py (chỉ đọc CSV, không cần mẫu)."""

from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest

from scripts import make_train_gt as m
from tools.samples import family_of, load_ground_truth

FIELDS = ["sample_id", "split", "family", "behavior_type", "package", "version", "campaign", "osv", "mo_ta"]


def _csv(tmp_path: Path, rows: list[dict]) -> Path:
    p = tmp_path / "list.csv"
    with open(p, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, FIELDS)
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in FIELDS})
    return p


ROWS = [
    {"sample_id": "2024-01-01-a-v1", "split": "train", "family": "fam_a", "behavior_type": "stealer",
     "package": "a", "version": "1", "osv": "MAL-1", "mo_ta": "gửi biến môi trường"},
    {"sample_id": "2024-01-02-b-v2", "split": "train", "family": "fam_b", "behavior_type": "la_hoac",
     "package": "b", "version": "2"},
    {"sample_id": "2024-01-03-c-v3", "split": "eval", "family": "fam_c", "behavior_type": "cryptominer"},
]


def test_only_selected_split_and_labels(tmp_path):
    out = tmp_path / "gt"
    assert m.make(_csv(tmp_path, ROWS), {"train"}, out) == (2, 0)
    gts = load_ground_truth(out)
    assert set(gts) == {"2024-01-01-a-v1", "2024-01-02-b-v2"}
    assert family_of(gts["2024-01-01-a-v1"]) == ("fam_a", "stealer")
    assert family_of(gts["2024-01-02-b-v2"]) == ("fam_b", "other")   # loại lạ -> other
    g = gts["2024-01-01-a-v1"]
    assert g["verdict"]["label"] == "malicious" and g["source"]["osv"] == ["MAL-1"]
    assert g["iocs"] == [] and g["attack"] == []                     # không bịa IOC/ATT&CK


def test_no_overwrite_without_force(tmp_path):
    out = tmp_path / "gt"
    out.mkdir()
    hand = out / "2024-01-01-a-v1.json"
    hand.write_text('{"viet_tay": true}', encoding="utf-8")
    assert m.make(_csv(tmp_path, ROWS), {"train"}, out) == (1, 1)
    assert json.loads(hand.read_text(encoding="utf-8")) == {"viet_tay": True}
    assert m.make(_csv(tmp_path, ROWS), {"train"}, out, force=True) == (2, 0)
    assert "family" in json.loads(hand.read_text(encoding="utf-8"))


@pytest.mark.parametrize("bad", ["../x", "a/b", ".hidden"])
def test_rejects_bad_sample_id(tmp_path, bad):
    with pytest.raises(ValueError):
        m.make(_csv(tmp_path, [{"sample_id": bad, "split": "train"}]), {"train"}, tmp_path / "gt")


def test_real_list_train_split(tmp_path):
    out = tmp_path / "gt"
    wrote, _ = m.make(Path("data/malicious_list.csv"), {"train"}, out)
    assert wrote == 49
    behs = {family_of(g)[1] for g in load_ground_truth(out).values()}
    assert behs <= set(m.BEHAVIORS) and "other" in behs and "stealer" in behs
