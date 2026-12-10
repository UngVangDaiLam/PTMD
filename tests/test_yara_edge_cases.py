from types import SimpleNamespace
from unittest.mock import Mock

from tools import yara_tool


def test_match_files_continues_after_scan_error():
    match = SimpleNamespace(
        rule="CMP198_PyPI_demo",
        strings=[(2, "$marker", b"demo")],
    )
    rules = Mock()
    rules.match.side_effect = [TimeoutError("scan timed out"), [match]]

    matched, hits = yara_tool.match_files(
        rules,
        [("first.txt", b"first"), ("second.txt", b"--demo")],
    )

    assert matched is True
    assert hits == [{
        "rule": "CMP198_PyPI_demo",
        "string": "$marker",
        "offset": 2,
        "data": "demo",
        "file": "second.txt",
    }]


def test_run_warns_when_both_sample_sets_are_empty(tmp_path, monkeypatch):
    package = tmp_path / "package"
    malicious = tmp_path / "malicious"
    benign = tmp_path / "benign"
    ground_truth = tmp_path / "ground_truth"
    for directory in (package, malicious, benign, ground_truth):
        directory.mkdir()

    monkeypatch.setattr(yara_tool, "yara", Mock())

    result = yara_tool.run({
        "rule": "rule CMP198_PyPI_demo { condition: true }",
        "path": str(package),
        "_malicious_dir": str(malicious),
        "_benign_dir": str(benign),
        "_ground_truth": str(ground_truth),
    })

    assert result["compiled"] is True
    assert result["malicious"]["total"] == 0
    assert result["benign"]["total"] == 0
    assert result["tpr"] is None
    assert result["fpr"] is None
    assert result["meets_target"] is False
    assert "trống" in result["warning"]