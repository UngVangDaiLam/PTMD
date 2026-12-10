import pytest

from tools import read_file


@pytest.mark.parametrize(
    "field, value",
    [
        ("start_line", "abc"),
        ("start_line", None),
        ("max_lines", "abc"),
        ("max_lines", None),
    ],
)
def test_read_file_invalid_line_parameters(tmp_path, field, value):
    sample = tmp_path / "sample.txt"
    sample.write_text("hello\nworld\n", encoding="utf-8")

    result = read_file.run({
        "path": str(sample),
        field: value,
    })

    assert "error" in result
    assert "start_line/max_lines" in result["error"]
    assert "content" not in result


def test_read_file_rejects_oversized_file(tmp_path):
    sample = tmp_path / "large.txt"
    sample.write_bytes(b"x" * (5 * 1024 * 1024 + 1))

    result = read_file.run({"path": str(sample)})

    assert "error" in result
    assert "file quá lớn" in result["error"]


def test_read_file_start_line_after_end(tmp_path):
    sample = tmp_path / "sample.txt"
    sample.write_text("line 1\nline 2\n", encoding="utf-8")

    result = read_file.run({
        "path": str(sample),
        "start_line": 10,
        "max_lines": 5,
    })

    assert result["file_lines"] == 2
    assert result["range"] == []
    assert result["content"] == ""
    assert result["iocs_in_view"] == []
    assert result["has_more"] is False