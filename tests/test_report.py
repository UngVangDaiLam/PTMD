import json
import subprocess
import sys
from pathlib import Path

import pytest

from agent.report import export_markdown, render_markdown


def test_render_markdown_formats_content():
    report = {
        "package": {"name": "gói thử"},
        "verdict": "suspicious",
        "family": "",
        "behaviors": [],
        "yara_rule": "dòng một\ndòng hai",
        "unknowns": None,
    }

    text = render_markdown(report)

    assert text.startswith("# Báo cáo phân tích gói PyPI\n")
    assert '    "name": "gói thử"' in text
    assert "## Kết luận\n\n    suspicious\n" in text
    assert "## Hành vi và bằng chứng\n\nDanh sách trống." in text
    assert "## Luật YARA\n\n    dòng một\n    dòng hai\n" in text

    for title in ("Họ và loại hành vi", "Điểm chưa xác minh", "Thống kê lần chạy"):
        assert f"## {title}\n\nChưa có dữ liệu." in text


def test_render_rejects_non_object():
    with pytest.raises(ValueError, match="object"):
        render_markdown([])


def test_export_handles_bom_and_uppercase_suffix(tmp_path):
    source = tmp_path / "sample.JSON"
    source.write_text('{"verdict": "đáng ngờ"}', encoding="utf-8-sig")

    target = export_markdown(source)

    assert target == tmp_path / "sample.md"
    assert "## Kết luận\n\n    đáng ngờ" in target.read_text(encoding="utf-8")


def test_export_rejects_wrong_suffix(tmp_path):
    with pytest.raises(ValueError, match=r"\.json"):
        export_markdown(tmp_path / "sample.txt")


def test_bad_json_preserves_previous_report(tmp_path):
    source = tmp_path / "sample.json"
    source.write_text("{", encoding="utf-8")
    target = source.with_suffix(".md")
    target.write_text("Bản trước", encoding="utf-8")

    with pytest.raises(json.JSONDecodeError):
        export_markdown(source)

    assert target.read_text(encoding="utf-8") == "Bản trước"


def test_report_cli(tmp_path):
    source = tmp_path / "sample.json"
    source.write_text('{"verdict": "benign"}', encoding="utf-8")

    result = subprocess.run(
        [sys.executable, "-m", "agent.report", str(source)],
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True,
        text=True,
        check=True,
    )

    target = source.with_suffix(".md")
    assert Path(result.stdout.strip()) == target
    assert "## Kết luận\n\n    benign" in target.read_text(encoding="utf-8")