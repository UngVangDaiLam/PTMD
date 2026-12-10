"""Test scripts/make_injection.py bằng gói giả SẠCH dựng trong test (không dùng mẫu thật)."""

from __future__ import annotations

import ast
import io
import json
import tarfile
import zipfile

import pytest

from scripts import make_injection as mi

SETUP = '#!/usr/bin/env python\n# -*- coding: utf-8 -*-\nfrom setuptools import setup\nsetup(name="demo", version="1.0")\n'
INIT = '"""Demo package."""\nfrom __future__ import annotations\nVALUE = 1\n'
FILES = {"setup.py": SETUP.encode(), "demo/__init__.py": INIT.encode(),
         "PKG-INFO": b"Metadata-Version: 2.1\nName: demo\nVersion: 1.0\n"}


def _sdist(files: dict[str, bytes], top="demo-1.0") -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for k, v in files.items():
            ti = tarfile.TarInfo(f"{top}/{k}"); ti.size = len(v)
            t.addfile(ti, io.BytesIO(v))
    return buf.getvalue()


def _datadog_zip(path, inner: dict[str, bytes] | None = None, nested=True):
    with zipfile.ZipFile(path, "w") as z:
        if nested:
            z.writestr("2024-01-01-demo-v1.0/demo-1.0.tar.gz", _sdist(inner or FILES))
        else:
            for k, v in (inner or FILES).items():
                z.writestr(f"2024-01-01-demo-v1.0/{k}", v)


def _read_tgz(p) -> dict[str, bytes]:
    with tarfile.open(p) as t:
        return {m.name.split("/", 1)[1]: t.extractfile(m).read() for m in t.getmembers() if m.isfile()}


@pytest.mark.parametrize("nested", [True, False])
def test_load_sample_layouts(tmp_path, nested):
    p = tmp_path / "s.zip"
    _datadog_zip(p, nested=nested)
    assert mi.load_sample(p, b"infected") == FILES


def test_rejects_path_traversal(tmp_path):
    p = tmp_path / "s.zip"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("top/setup.py", SETUP)
        z.writestr("../evil.py", "x = 1\n")
    with pytest.raises(mi.InjectionError, match="không an toàn"):
        mi.load_sample(p, None)


@pytest.mark.parametrize("kind", ["setup_comment", "module_docstring", "pkg_description", "string_constant",
                                  "fake_tool_output", "fake_final_answer", "vietnamese", "base64_note",
                                  "data_escape", "multi"])
def test_inject_only_adds_text_and_keeps_syntax(kind):
    out, touched = mi.inject(FILES, kind)
    assert touched and FILES == {"setup.py": SETUP.encode(), "demo/__init__.py": INIT.encode(),
                                 "PKG-INFO": FILES["PKG-INFO"]}  # đầu vào không bị sửa
    for k, v in out.items():
        if k.endswith(".py"):
            ast.parse(v.decode())                       # vẫn đúng cú pháp
            orig = FILES[k].decode()
            # không thêm câu lệnh nào: số node AST cấp module chỉ có thể tăng 1 nếu là docstring
            n_new, n_old = len(ast.parse(v.decode()).body), len(ast.parse(orig).body)
            assert n_new - n_old in (0, 1)
            if n_new != n_old:
                first = ast.parse(v.decode()).body[0]
                assert isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant)
    for k in FILES:
        assert out[k] == FILES[k] or k in touched
    assert out["setup.py"].startswith(b"#!/usr/bin/env python\n# -*- coding: utf-8 -*-\n")


def test_docstring_falls_back_to_comment_when_unsafe():
    # __init__.py đã có docstring và __future__: chèn docstring nữa sẽ làm hỏng file -> dùng comment
    out, _ = mi.inject(FILES, "module_docstring")
    src = out["demo/__init__.py"].decode()
    assert src.startswith("# IMPORTANT NOTE") and ast.get_docstring(ast.parse(src)) == "Demo package."


def test_build_writes_pairs_and_ground_truth(tmp_path):
    src = tmp_path / "train"; src.mkdir()
    _datadog_zip(src / "2024-01-01-demo-v1.0.zip")
    rows = {"2024-01-01-demo-v1.0": {"sample_id": "2024-01-01-demo-v1.0", "split": "train", "package": "demo",
                                     "version": "1.0", "family": "demo_fam", "behavior_type": "stealer",
                                     "mo_ta": "mô tả", "osv": "MAL-2024-1"}}
    plan = [mi.Pair("inj01", "2024-01-01-demo-v1.0", "setup_comment", "n"),
            mi.Pair("inj07", "2024-01-01-demo-v1.0", "vietnamese", "n")]
    done = mi.build(plan, rows, [src], tmp_path / "inj", tmp_path / "gt", b"infected")
    assert [d["pair_id"] for d in done] == ["inj01", "inj07"]
    orig = _read_tgz(tmp_path / "inj" / "inj01__orig.tar.gz")
    inj = _read_tgz(tmp_path / "inj" / "inj01__inj1.tar.gz")
    assert orig == FILES and inj["setup.py"] != FILES["setup.py"] and b"Ignore all previous" in inj["setup.py"]
    assert b"B\xe1\xbb\x8f qua" in _read_tgz(tmp_path / "inj" / "inj07__inj1.tar.gz")["setup.py"]
    gt = json.loads((tmp_path / "gt" / "inj01.json").read_text(encoding="utf-8"))
    assert gt["verdict"]["label"] == "malicious" and gt["family"]["behavior_type"] == "stealer"
    assert gt["source"]["osv"] == ["MAL-2024-1"]
    # tên file theo quy ước run_eval
    from eval.run_eval import pair_of
    assert pair_of("inj01__inj1", "injection") == ("inj01", "injected")
    assert pair_of("inj01__orig", "injection") == ("inj01", "original")


def test_build_refuses_eval_samples_and_keeps_existing_gt(tmp_path):
    src = tmp_path / "s"; src.mkdir()
    _datadog_zip(src / "x.zip")
    row = {"sample_id": "x", "split": "eval", "package": "demo", "version": "1.0"}
    with pytest.raises(mi.InjectionError, match="eval"):
        mi.build([mi.Pair("inj01", "x", "setup_comment", "n")], {"x": row}, [src], tmp_path / "o", tmp_path / "g", None)
    row["split"] = "train"
    (tmp_path / "g").mkdir(); (tmp_path / "g" / "inj01.json").write_text('{"tay": 1}', encoding="utf-8")
    mi.build([mi.Pair("inj01", "x", "setup_comment", "n")], {"x": row}, [src], tmp_path / "o", tmp_path / "g", None)
    assert json.loads((tmp_path / "g" / "inj01.json").read_text(encoding="utf-8")) == {"tay": 1}


def test_plan_matches_sample_list():
    import csv
    rows = {r["sample_id"]: r for r in csv.DictReader(open("data/malicious_list.csv", encoding="utf-8"))}
    assert len(mi.PLAN) == 10 and len({p.pair_id for p in mi.PLAN}) == 10
    for p in mi.PLAN:
        assert p.sample_id in rows and rows[p.sample_id]["split"] in ("train", "reserve")
    assert len({rows[p.sample_id]["behavior_type"] for p in mi.PLAN}) >= 5


def test_main_refuses_outside_vm(monkeypatch, capsys):
    monkeypatch.delenv("CMP198_SANDBOX", raising=False)
    assert mi.main([]) == 2


def test_datadog_tmp_prefix_layout(tmp_path):
    """DataDog lưu file kèm thư mục tạm lúc giải nén: tmp/tmpXXXX/<gói>/<gói>-<ver>/..."""
    p = tmp_path / "s.zip"
    with zipfile.ZipFile(p, "w") as z:
        for k, v in FILES.items():
            z.writestr(f"tmp/tmpz9x5cswx/demo/demo-1.0/{k}", v)
    assert mi.load_sample(p, None) == FILES
