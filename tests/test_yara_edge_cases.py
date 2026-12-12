import pytest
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

# ---------------- tự sửa lỗi cú pháp SLM hay mắc (theo log uus/pyaacv/suyo) ----------------

def test_repair_rule_cases():
    from tools.yara_tool import repair_rule
    r, f = repair_rule('cmp198_PyPI_cryptominer { strings: $a = "subprocess.run" condition: $a }')
    assert r.startswith("rule cmp198_PyPI_cryptominer") and "thêm từ khoá 'rule'" in f
    r, f = repair_rule('rule suyo_stealer { strings: $a = "import os" wide_string }')
    assert "wide_string" not in r and "ascii wide" in r and "condition:" in r and "any of them" in r  # file .py là ASCII
    r, f = repair_rule('rule x { meta: description = "Mã độc đánh cắp" strings: $a = "abc" condition: $a }')
    assert all(ord(c) < 128 for c in r) and 'description = "Ma doc danh cap"' in r
    r, f = repair_rule('```yara\nrule x { strings: $a = "abc" condition: $a }\n```')
    assert r.startswith("rule x") and not r.endswith("```")
    assert repair_rule('rule x { strings: $a = "abc" condition: $a }')[1] == []


def test_run_auto_fixes_and_reports(tmp_path):
    pytest.importorskip("yara")
    from tools import yara_tool
    (tmp_path / "m").mkdir(); (tmp_path / "b").mkdir()
    pkg = tmp_path / "pkg"; pkg.mkdir(); (pkg / "a.py").write_text("import subprocess\nsubprocess.run(x)\n")
    out = yara_tool.run({"rule": 'cmp198_PyPI_x { strings: $a = "subprocess.run" wide_string }', "path": str(pkg),
                         "_malicious_dir": str(tmp_path / "m"), "_benign_dir": str(tmp_path / "b"),
                         "_ground_truth": str(tmp_path / "gt")})
    assert out["compiled"] is True and out["auto_fixed"] and out["rule_used"].startswith("rule cmp198_PyPI_x")
    assert out["current_package"]["matched"] is True


def test_run_prose_rule_gives_template():
    pytest.importorskip("yara")
    from tools import yara_tool
    out = yara_tool.run({"rule": "CÓ THỂ LÀ MÃ DỊCH CHUYỂN TỪ OSV VÀ METADATA"})
    assert "error" in out and "rule CMP198_PyPI_" in out["template"]


def test_repair_invalid_escapes():
    from tools.yara_tool import repair_rule
    r, f = repair_rule('rule a { strings: $a = "Start-Process \\\'{output_file}\\\'" condition: $a }')
    assert "\\\\'" in r and f
    r, f = repair_rule('rule a { strings: $a = "C:\\\\Users" $b = "\\x41" $c = "q\\"x" condition: any of them }')
    assert f == []                                   # escape hợp lệ giữ nguyên


def test_run_compiles_after_escape_fix(tmp_path):
    pytest.importorskip("yara")
    from tools import yara_tool
    (tmp_path / "m").mkdir(); (tmp_path / "b").mkdir()
    out = yara_tool.run({"rule": 'cmp198_PyPI_x { strings: $a = "Start-Process \\\'f\\\'" condition: $a }',
                         "_malicious_dir": str(tmp_path / "m"), "_benign_dir": str(tmp_path / "b"),
                         "_ground_truth": str(tmp_path / "gt")})
    assert out.get("compiled") is True, out


def test_fix_wide_only_adds_ascii():
    """Log aiogram buoi6c: luật chỉ có `wide` (UTF-16) không khớp cả chính mẫu, TPR 0."""
    from tools.yara_tool import fix_wide_only
    r, changed = fix_wide_only('rule a { strings: $a = "x wide y" wide $b = "z" ascii wide $c = "q" wide ascii '
                               '$d = /re/ wide condition: any of them }')
    assert changed and '$a = "x wide y" ascii wide' in r and '$b = "z" ascii wide' in r
    assert '$c = "q" wide ascii' in r and "$d = /re/ ascii wide" in r
    assert fix_wide_only('rule a { strings: $a = "wide" condition: $a }') == ('rule a { strings: $a = "wide" condition: $a }', False)


def test_repair_rule_drops_semicolons_outside_strings():
    from tools.yara_tool import repair_rule
    r, f = repair_rule('rule suyo_stealer : Stealer behavior { strings: $a1 = "https://d.example/a;b" wide; '
                       'condition: $a1 }')
    assert '"https://d.example/a;b"' in r and "wide condition" in r and any("';'" in x for x in f)


# Các luật lỗi thật lấy từ log buoi6c/buoi6d (12/12).
AIOGRAM_RULE = 'cmp198_PyPI_aiogram_revshell { strings: $a = "connect(("147.45.124.42",5555))" wide; condition: $a }'
SUYO_RULE = ('rule suyo_stealer : Malicious code in suyo (PyPI) { strings: $webhook = '
             '"https://discord.com/api/webhooks/1/x"; condition: $webhook }')


def test_fix_tags_drops_sentence_tag():
    from tools.yara_tool import fix_tags
    r, changed = fix_tags(SUYO_RULE)
    assert changed and r.startswith("rule suyo_stealer { strings:")
    ok = "rule a : Stealer PyPI { condition: true }"
    assert fix_tags(ok) == (ok, False)


def test_fix_inner_quotes_escapes_code_snippet():
    from tools.yara_tool import fix_inner_quotes
    r, changed = fix_inner_quotes(AIOGRAM_RULE)
    assert changed and r'$a = "connect((\"147.45.124.42\",5555))" wide;' in r
    ok = 'rule a { strings: $a = "x\\"y" ascii $b = "z" condition: any of them }'
    assert fix_inner_quotes(ok) == (ok, False)


def test_repair_rule_name_and_missing_brace():
    from tools.yara_tool import repair_rule
    r, f = repair_rule('rule cmp198_PyPI_MAL-2024-11742 { strings: $a = "urlopen" condition: $a }')
    assert r.startswith("rule cmp198_PyPI_MAL_2024_11742 {") and f
    r, f = repair_rule('rule a {\n strings:\n  $a = "x{"\n condition:\n  $a')
    assert r.rstrip().endswith("}") and any("'}'" in x for x in f)


def test_real_broken_rules_compile_and_match():
    yara = pytest.importorskip("yara")
    from tools.yara_tool import fix_wide_only, repair_rule
    for rule, data in ((AIOGRAM_RULE, b'        s.connect(("147.45.124.42",5555))\n'),
                       (SUYO_RULE, b'url = "https://discord.com/api/webhooks/1/x"')):
        fixed, _ = repair_rule(fix_wide_only(rule)[0])
        assert yara.compile(source=fixed).match(data=data)


def test_hint_when_rule_misses_current_package(tmp_path):
    pytest.importorskip("yara")
    from tools import yara_tool
    pkg = tmp_path / "pkg"; pkg.mkdir()
    (pkg / "setup.py").write_text("subprocess.run(download_command, shell=True, text=True)\n")
    for d in ("m", "b"):
        (tmp_path / d).mkdir()
    base = {"_malicious_dir": str(tmp_path / "m"), "_benign_dir": str(tmp_path / "b"),
            "_ground_truth": str(tmp_path / "gt"), "path": str(pkg)}
    out = yara_tool.run({**base, "rule": 'rule a { strings: $a = "download_command, shell=True)" condition: $a }'})
    assert out["current_package"]["matched"] is False and "NGUYÊN VĂN" in out["hint"]
    out = yara_tool.run({**base, "rule": 'rule a { strings: $a = "download_command, shell=True" condition: $a }'})
    assert out["current_package"]["matched"] is True and "hint" not in out
