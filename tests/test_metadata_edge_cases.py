from tools import metadata


def test_read_metadata_invalid_pyproject(tmp_path):
    (tmp_path / "pyproject.toml").write_text("[project\n", encoding="utf-8")

    result = metadata.run({"path": str(tmp_path)})

    assert result["pyproject"]["parse_error"]
    assert result["pyproject"]["file"] == "pyproject.toml"