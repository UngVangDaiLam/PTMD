from unittest.mock import Mock

from tools import fuzzy


def test_compare_excludes_own_package_but_keeps_identical_file_in_other_package():
    fingerprint = {"file": "setup.py", "sha256": "same-file-hash"}
    own_entry = {
        "sample": "current-package",
        "file": "setup.py",
        "sha256": "same-file-hash",
        "package_sha256": "current-package-hash",
    }
    other_entry = {
        **own_entry,
        "sample": "other-package",
        "package_sha256": "other-package-hash",
    }

    matches = fuzzy.compare(
        [fingerprint],
        [own_entry, other_entry],
        exclude_package="current-package-hash",
    )

    assert [match["match_sample"] for match in matches] == ["other-package"]
    assert matches[0]["exact"] is True


def test_compare_continues_after_invalid_tlsh_and_accepts_limit(monkeypatch):
    fake_tlsh = Mock()
    fake_tlsh.diff.side_effect = [ValueError("invalid digest"), fuzzy.TLSH_MAX]
    monkeypatch.setattr(fuzzy, "tlsh", fake_tlsh)

    fingerprint = {"file": "main.py", "sha256": "current", "tlsh": "query"}
    index = [
        {"sample": "broken", "sha256": "a", "tlsh": "invalid"},
        {"sample": "at-limit", "sha256": "b", "tlsh": "valid"},
    ]

    matches = fuzzy.compare([fingerprint], index)

    assert [match["match_sample"] for match in matches] == ["at-limit"]
    assert matches[0]["tlsh_distance"] == fuzzy.TLSH_MAX
    assert matches[0]["exact"] is False