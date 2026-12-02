"""Test scripts/scan_samples.py với GuardDog/Semgrep giả (không cần cài hai tool, không có mẫu thật)."""

from __future__ import annotations

import io
import tarfile
from pathlib import Path

import pytest

from scripts import scan_samples


def make_pkg(dest: Path, name: str, setup: str) -> Path:
    data = setup.encode()
    with tarfile.open(dest / f"{name}.tar.gz", "w:gz") as tf:
        ti = tarfile.TarInfo(f"{name}/setup.py")
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
    return dest / f"{name}.tar.gz"


@pytest.fixture
def data(tmp_path):
    d = tmp_path / "data"
    for s in ("malicious", "benign"):
        (d / s).mkdir(parents=True)
    make_pkg(d / "malicious", "caught-1.0", "SECRET_CODE = 'exec(b64)'\n")
    make_pkg(d / "malicious", "missed-1.0", "print('quiet')\n")
    make_pkg(d / "benign", "clean-1.0", "print('hello')\n")
    make_pkg(d / "benign", "noisy-1.0", "SECRET_CODE = 'exec(b64)'\n")
    (d / "malicious" / "broken-1.0.tar.gz").write_bytes(b"\x1f\x8bnot a tar")
    return d


def fake_tools(monkeypatch):
    def gd(inp):
        hit = "SECRET_CODE" in next(Path(inp["path"]).rglob("setup.py")).read_text()
        return {"triggered_rules": [{"rule": "code-execution", "count": 1,
                                     "findings": [{"file": "x/setup.py", "line": 1, "code": "SECRET_CODE"}]}]
                if hit else []}

    def sg(inp):
        return {"rules": [{"rule": "cmp198-long-base64-blob", "severity": "WARNING", "count": 1,
                           "findings": [{"file": "x/setup.py", "line": 1, "code": "SECRET_CODE"}]}]}

    monkeypatch.setattr(scan_samples.guarddog_tool, "run", gd)
    monkeypatch.setattr(scan_samples.semgrep_tool, "run", sg)


def test_scan_and_outputs(data, tmp_path, monkeypatch):
    fake_tools(monkeypatch)
    rows = scan_samples.scan(["malicious", "benign"], data, None, {}, log=lambda *_: None)
    by = {r["sample"]: r for r in rows}
    assert by["caught-1.0"]["detected"] is True
    assert by["missed-1.0"]["detected"] is False  # chỉ có Semgrep WARNING -> vẫn tính là lọt
    assert by["noisy-1.0"]["detected"] is True and by["clean-1.0"]["detected"] is False
    assert by["broken-1.0"]["detected"] is None and "extract_error" in by["broken-1.0"]

    js, cs, md = scan_samples.write_outputs(rows, tmp_path / "out")
    text = md.read_text(encoding="utf-8")
    assert "lọt 1" in text and "báo nhầm 1" in text
    assert "missed-1.0" in text.split("## Mẫu độc bị lọt")[1].split("##")[0]
    for p in (js, cs, md):
        assert "SECRET_CODE" not in p.read_text(encoding="utf-8-sig"), "không được chép mã của mẫu ra file"


def test_cli_refuses_outside_sandbox(monkeypatch, capsys):
    monkeypatch.delenv("CMP198_SANDBOX", raising=False)
    assert scan_samples.main([]) == 3
    assert "CMP198_SANDBOX" in capsys.readouterr().err


def test_cli_runs_in_sandbox(data, tmp_path, monkeypatch):
    fake_tools(monkeypatch)
    monkeypatch.setenv("CMP198_SANDBOX", "1")
    out = tmp_path / "res"
    assert scan_samples.main(["--data", str(data), "--sets", "malicious", "--limit", "2",
                              "--config", str(tmp_path / "none.yaml"), "--out", str(out)]) == 0
    assert (out / "scan.md").is_file() and len((out / "scan.jsonl").read_text().splitlines()) == 2
