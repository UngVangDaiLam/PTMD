"""Test chỉ chạy được trong VM Linux (giai đoạn 1, việc 2 của Trần Bảo trong bảng phân công v3).

- Zip có mật khẩu: thư viện chuẩn của Python không TẠO được zip mã hoá, nên dùng lệnh `zip -P`
  (Kali có sẵn). Không có lệnh `zip` (vd. Windows) thì tự bỏ qua.
- TLSH: `py-tlsh` không build được trên Windows thiếu trình biên dịch C; thiếu thì tự bỏ qua.

Dữ liệu ở đây là file tự viết, vô hại. Chạy riêng: `pytest -v tests/test_vm_only.py`
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from tools.safe_extract import ExtractionError, extract_package
from tools.samples import open_sample

needs_zip = pytest.mark.skipif(shutil.which("zip") is None, reason="không có lệnh zip (chạy trong VM Kali)")

SETUP = "from setuptools import setup\nsetup(name='demo', version='0.1')\n"


def make_encrypted_zip(tmp: Path, password: str = "infected") -> Path:
    src = tmp / "src"
    (src / "demo-0.1").mkdir(parents=True)
    (src / "demo-0.1" / "setup.py").write_text(SETUP)
    (src / "demo-0.1" / "PKG-INFO").write_text("Name: demo\nVersion: 0.1\n")
    out = tmp / "demo-0.1.zip"
    subprocess.run(["zip", "-q", "-r", "-P", password, str(out), "demo-0.1"], cwd=src, check=True)
    return out


@needs_zip
def test_encrypted_zip_with_password(tmp_path):
    arc = make_encrypted_zip(tmp_path)
    r = extract_package(arc, temp_root=tmp_path, password=b"infected")
    try:
        assert sorted(r.files) == ["demo-0.1/PKG-INFO", "demo-0.1/setup.py"]
        assert (r.root / "demo-0.1" / "setup.py").read_text() == SETUP
        assert r.warnings == []
    finally:
        shutil.rmtree(r.root, ignore_errors=True)


@needs_zip
def test_encrypted_zip_without_password_is_skipped(tmp_path):
    arc = make_encrypted_zip(tmp_path)
    r = extract_package(arc, temp_root=tmp_path)
    try:
        assert r.files == []
        assert sum("mã hoá" in w for w in r.warnings) == 2
    finally:
        shutil.rmtree(r.root, ignore_errors=True)


@needs_zip
def test_encrypted_zip_wrong_password(tmp_path):
    arc = make_encrypted_zip(tmp_path)
    (tmp_path / "t").mkdir()
    with pytest.raises(ExtractionError):
        extract_package(arc, temp_root=tmp_path / "t", password=b"sai-mat-khau")
    assert list((tmp_path / "t").iterdir()) == []  # đã dọn thư mục tạm


@needs_zip
def test_datadog_style_nested(tmp_path):
    """Kiểu mẫu DataDog: zip mật khẩu bọc một file .tar.gz bên trong."""
    import tarfile
    pkg = tmp_path / "pkg" / "demo-0.1"
    pkg.mkdir(parents=True)
    (pkg / "setup.py").write_text(SETUP)
    inner = tmp_path / "inner" / "demo-0.1.tar.gz"
    inner.parent.mkdir()
    with tarfile.open(inner, "w:gz") as tf:
        tf.add(pkg, arcname="demo-0.1")
    outer = tmp_path / "2024-01-01-demo-v0.1.zip"
    subprocess.run(["zip", "-q", "-j", "-P", "infected", str(outer), str(inner)], check=True)
    with open_sample(outer, password=b"infected") as root:
        assert (root / "setup.py").read_text() == SETUP and root.name == "demo-0.1"  # open_sample trả gốc gói thật


# ---------------- TLSH ----------------

def _code(variant: int) -> bytes:
    lines = [
        "import os, json, platform",
        "from setuptools import setup",
        "from setuptools.command.install import install",
        "",
        "class Hook(install):",
        "    def run(self):",
        f"        info = {{'host': platform.node(), 'user': os.environ.get('USER'), 'v': {variant}}}",
        "        payload = json.dumps(info).encode()",
        "        print(len(payload))",
        "        install.run(self)",
        "",
    ]
    lines += [f"def helper_{i}(x):\n    return x * {i} + {variant}\n" for i in range(12)]
    lines.append(f"setup(name='demo{variant}', version='0.{variant}', cmdclass={{'install': Hook}})")
    return "\n".join(lines).encode()


def test_tlsh_fingerprint_and_compare(tmp_path):
    pytest.importorskip("tlsh")
    from tools import fuzzy
    a, b = fuzzy.fingerprint(_code(1)), fuzzy.fingerprint(_code(2))
    assert a.get("tlsh") and b.get("tlsh"), "TLSH phải tính được với file ≥ 64 byte"
    far = fuzzy.fingerprint(("lorem ipsum dolor sit amet " * 40 + "zxcv qwer asdf " * 30).encode())

    index = [{"sample": "known", "family": "beacon-demo", "behavior_type": "dependency_confusion_beacon",
              "file": "setup.py", "package_sha256": "x", **b}]
    near = fuzzy.compare([dict(a, file="setup.py")], index)
    assert near and near[0]["tlsh_distance"] is not None and near[0]["tlsh_distance"] <= fuzzy.TLSH_MAX
    assert near[0]["family"] == "beacon-demo"
    if far.get("tlsh"):
        import tlsh
        assert tlsh.diff(a["tlsh"], far["tlsh"]) > near[0]["tlsh_distance"]
