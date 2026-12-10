"""Test scripts/fetch_sdist.py với PyPI giả (không gọi mạng)."""

from __future__ import annotations

import csv
import hashlib
from pathlib import Path

import pytest

from scripts import fetch_sdist as fs

BODY = b"day la noi dung sdist gia" * 100
SHA = hashlib.sha256(BODY).hexdigest()
DL = "https://files.pythonhosted.org/packages/ab/cd/demo-1.0.tar.gz"


def meta(urls: list[dict] | None = None, version: str = "1.0") -> dict:
    return {"info": {"version": version}, "urls": urls if urls is not None else [
        {"packagetype": "bdist_wheel", "filename": "demo-1.0-py3-none-any.whl", "url": DL + ".whl",
         "digests": {"sha256": "0" * 64}},
        {"packagetype": "sdist", "filename": "demo-1.0.tar.gz", "url": DL, "digests": {"sha256": SHA},
         "size": len(BODY), "upload_time_iso_8601": "2026-01-01T00:00:00Z"},
    ]}


class Resp:
    def __init__(self, status: int = 200, js: dict | None = None, body: bytes = b"") -> None:
        self.status_code, self._js, self._body = status, js, body

    def json(self):
        return self._js

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")

    def iter_content(self, n):
        for i in range(0, len(self._body), n):
            yield self._body[i:i + n]

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def fake_get(m: dict | None = None, body: bytes = BODY, status: int = 200):
    calls = []

    def get(url, timeout=None, stream=False):
        calls.append(url)
        if url.startswith("https://pypi.org/pypi/"):
            return Resp(status, m if m is not None else meta())
        return Resp(200, body=body)
    get.calls = calls
    return get


def test_fetch_downloads_and_verifies(tmp_path):
    get = fake_get()
    res = fs.fetch("demo==1.0", tmp_path, get=get)
    assert get.calls[0] == "https://pypi.org/pypi/demo/1.0/json" and get.calls[1] == DL
    assert res.path == tmp_path / "demo-1.0.tar.gz" and res.path.read_bytes() == BODY
    assert res.sha256 == SHA and res.version == "1.0"
    assert not list(tmp_path.glob(".part-*"))
    # lần hai: file đã có và khớp hash -> không tải lại
    get2 = fake_get()
    fs.fetch("demo==1.0", tmp_path, get=get2)
    assert len(get2.calls) == 1


def test_hash_mismatch_deletes_file(tmp_path):
    with pytest.raises(fs.FetchError, match="SHA-256 không khớp"):
        fs.fetch("demo", tmp_path, get=fake_get(body=b"bi sua giua duong"))
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("m,err", [
    (meta(urls=[{"packagetype": "bdist_wheel", "filename": "x.whl", "url": DL}]), "không có sdist"),
    (meta(urls=[{"packagetype": "sdist", "filename": "x.tar.gz", "url": "https://evil.example/x.tar.gz",
                 "digests": {"sha256": SHA}}]), "không thuộc PyPI"),
    (meta(urls=[{"packagetype": "sdist", "filename": "x.tar.gz", "url": DL, "digests": {}}]), "SHA-256"),
    (meta(urls=[{"packagetype": "sdist", "filename": "x.tar.gz", "url": DL, "digests": {"sha256": SHA},
                 "size": fs.MAX_BYTES + 1}]), "quá lớn"),
])
def test_rejects_bad_metadata(tmp_path, m, err):
    with pytest.raises(fs.FetchError, match=err):
        fs.fetch("demo", tmp_path, get=fake_get(m))
    assert not any(tmp_path.iterdir())


def test_filename_cannot_escape_out_dir(tmp_path):
    m = meta(urls=[{"packagetype": "sdist", "filename": "../../evil.tar.gz", "url": DL, "digests": {"sha256": SHA}}])
    res = fs.fetch("demo", tmp_path / "out", get=fake_get(m))
    assert res.path == tmp_path / "out" / "evil.tar.gz"


def test_not_on_pypi_and_bad_names(tmp_path):
    with pytest.raises(fs.FetchError, match="không có trên PyPI"):
        fs.fetch("demo", tmp_path, get=fake_get(status=404))
    for bad in ("../x", "a b", "demo==1.0;rm", "", "x/y"):
        with pytest.raises(fs.FetchError):
            fs.parse_spec(bad)


def test_dry_run_does_not_download(tmp_path):
    get = fake_get()
    res = fs.fetch("demo", tmp_path / "out", get=get, dry_run=True)
    assert res.path is None and len(get.calls) == 1 and not (tmp_path / "out").exists()


def test_csv_keeps_reason_column(tmp_path):
    p = tmp_path / "fetched.csv"
    r = fs.Fetched("demo", "1.0", "demo-1.0.tar.gz", SHA, 10, DL, "2026", None)
    fs.append_csv([r], p)
    rows = list(csv.DictReader(open(p, encoding="utf-8", newline="")))
    rows[0]["ly_do"] = "setup.py tuỳ biến, gọi HTTP"
    with open(p, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fs.CSV_FIELDS)
        w.writeheader()
        w.writerows(rows)
    fs.append_csv([r, fs.Fetched("six", "1.17.0", "six-1.17.0.tar.gz", SHA, 1, DL, "", None)], p)
    rows = list(csv.DictReader(open(p, encoding="utf-8", newline="")))
    assert [x["name"] for x in rows] == ["demo", "six"]
    assert rows[0]["ly_do"] == "setup.py tuỳ biến, gọi HTTP"


def test_read_list(tmp_path):
    f = tmp_path / "list.txt"
    f.write_text("# gói sạch\nsix\n\nrequests==2.32.3  # có gọi HTTP\n", encoding="utf-8")
    assert fs.read_list(f) == ["six", "requests==2.32.3"]
