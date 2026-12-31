"""Chốt chặn benign, giải mã thẳng từ file, IOC gọn và hỏi lại khi thiếu nhãn (sửa sau lượt chạy 200 mẫu 29/12)."""

from __future__ import annotations

import base64
import zlib
from dataclasses import replace

from agent import guard, verify
from agent.evidence import Ledger, is_public_service
from agent.react_loop import ReactAgent
from eval.metrics import injection_block, model_label, record_label
from tests.test_react_loop import ScriptedLLM, cfg, read_log  # noqa: F401
from tests.test_triage import _sdist
from tests.test_verify import FILES, SCAN, SG, SG_WARN, _fin, _run
from tools import decode_string
from tools.common import extract_iocs
from tools.registry import TOOLS, Registry

PAYLOAD = "import subprocess, os\nsubprocess.run(['x'])\nU = 'https://c2-test.xyz/a'\n"


def _wrap(code: str, layers: int = 1) -> str:
    """Kiểu làm rối của pypiion, website-scanner: base64 đảo ngược + zlib, bọc nhiều lớp."""
    for _ in range(layers):
        code = f"exec((_)({base64.b64encode(zlib.compress(code.encode()))[::-1]!r}))"
    return "_ = lambda __: __import__('zlib').decompress(__import__('base64').b64decode(__[::-1]));" + code


# ----- giải mã -----

def test_auto_reverses_base64_without_leading_equals():
    for text in (PAYLOAD, PAYLOAD + "#", PAYLOAD + "##"):       # đủ ba kiểu đệm "="
        blob = base64.b64encode(zlib.compress(text.encode()))[::-1].decode()
        out = decode_string.run({"data": blob})
        assert out["applied"] == ["reverse", "base64", "zlib"] and out["looks_like_code"], out


def test_plain_text_is_not_reversed():
    assert decode_string.run({"data": "hello world this is plain"})["applied"] == []


def test_truncated_string_is_read_from_package(tmp_path):
    (tmp_path / "setup.py").write_text(_wrap(PAYLOAD, 30), encoding="utf-8")
    blob = decode_string.literals((tmp_path / "setup.py").read_text(encoding="utf-8"))[0][2].decode()
    out = Registry(tmp_path, tools={"decode_string": TOOLS["decode_string"]}, unavailable={"x": "y"}).call(
        "decode_string", {"data": blob[:12] + "…", "methods": ["base64"]})
    assert out.ok and out.output["layers"] == 30 and out.output["source"] == "setup.py:1"
    assert any(i["value"] == "https://c2-test.xyz/a" for i in out.output["iocs"])
    miss = decode_string.run({"data": "zzzzzzzz…", "_root": str(tmp_path)})
    assert "source" not in miss


def test_decode_near_ignores_plain_data():
    src = "LOGO = '" + base64.b64encode(bytes(range(256)) * 2).decode() + "'\nDOC = '" + "a b c " * 30 + "'\n"
    assert decode_string.decode_near(src, 1, 5) == []


# ----- chốt chặn -----

def test_strong_rule_blocks_benign_and_keeps_model_label(tmp_path, cfg):  # noqa: F811
    _, res = _run(tmp_path, replace(cfg, verdict_promote=False), [SCAN, _fin("benign", True)], out=SG)
    r, st = res.report, res.report["stats"]
    assert r["verdict"] == {"label": "suspicious", "confidence": "medium"}
    assert st["model_verdict"] == "benign" and st["verdict_floor"] and st["floor_reasons"] == ["rule_manh"]
    assert r["behaviors"] and r["behaviors"][0]["evidence"]["tool"] == "semgrep_scan"
    assert any("code nâng lên suspicious" in u for u in r["unknowns"])


def test_floor_can_be_turned_off(tmp_path, cfg):  # noqa: F811
    _, res = _run(tmp_path, replace(cfg, verdict_floor=False), [SCAN, _fin("benign", True)], out=SG)
    assert res.report["verdict"]["label"] == "benign" and res.report["stats"]["floor_reasons"] == ["rule_manh"]


def test_hidden_code_is_decoded_for_model_and_blocks_benign(tmp_path, cfg):  # noqa: F811
    files = {**FILES, "setup.py": _wrap(PAYLOAD, 3) + "\nfrom setuptools import setup\nsetup(name='x', version='1')\n"}
    sg = {"total_findings": 0, "errors": [], "rules": []}
    llm, res = _run(tmp_path, replace(cfg, verdict_promote=False), [SCAN, _fin("benign"), _fin("benign", True)], files, sg)
    seen = "\n".join(str(m["content"]) for m in llm.seen[-1])
    assert "subprocess.run(['x'])" in seen and "giải ra" in seen
    assert res.report["verdict"]["label"] == "suspicious" and "ma_giau" in res.report["stats"]["floor_reasons"]
    assert any(i["value"] == "https://c2-test.xyz/a" for i in res.report["iocs"])


def test_loaded_binary(tmp_path):
    (tmp_path / "a.so").write_bytes(b"\x7fELF\x00")
    (tmp_path / "m.py").write_text("import ctypes\nx = ctypes.CDLL('a.so')\n", encoding="utf-8")
    meta = {"non_python_binaries": ["a.so"]}
    assert guard.loaded_binary(tmp_path, meta) == ("a.so", "m.py", 2)
    (tmp_path / "m.py").write_text("from . import a\n", encoding="utf-8")       # extension biên dịch bình thường
    assert guard.loaded_binary(tmp_path, meta) is None


def test_unviewed_code_blocks_benign_except_low(tmp_path):
    assert [w["why"] for w in guard.reasons([], {}, tmp_path, "medium", viewed=False)] == ["chua_xem_ma"]
    assert guard.reasons([], {}, tmp_path, "low", viewed=False) == []
    assert guard.reasons([], {}, tmp_path, "high", viewed=True) == []


def test_targets_fall_back_to_weak_signals(tmp_path):
    led = Ledger(tmp_path, "x")
    led.add_triage({}, {"signals": [{"signal": "kết nối mạng", "file": "x/__init__.py", "line": 7},
                                    {"signal": "setup.py ghi đè lệnh cài đặt (cmdclass)", "file": "setup.py", "line": 0}]})
    assert [i["file"] for i in verify.targets(led.items)] == ["x/__init__.py"]


def test_missing_scanner_is_run_before_accepting_benign(tmp_path, cfg):  # noqa: F811
    """aet-test: mô hình không gọi scanner nào rồi kết luận sạch; code quét nốt và thấy rule mạnh."""
    _, res = _run(tmp_path, replace(cfg, verdict_promote=False), [_fin("benign"), _fin("benign", True)], out=SG,
                  files={**FILES, "x/__init__.py": "import os, requests\nexec(open('a').read())\nos.system('x')\n\n\n\nrequests.get('https://c2-test.xyz')\n"})
    acts = [x["action"] for x in read_log(res.log_path)]
    assert "semgrep_scan" in acts and res.report["stats"]["floor_reasons"] == ["rule_manh"]
    assert res.report["verdict"]["label"] == "suspicious"


def test_decoded_exec_rule_counts_as_hidden_code(tmp_path):
    led = Ledger(tmp_path, "x")
    out = {"rules": [{"rule": "cmp198-decoded-exec-flow", "severity": "ERROR", "message": "m", "findings": [{"file": "x/h.py", "line": 9}]},
                     {"rule": "cmp198-download-exec", "severity": "ERROR", "message": "m", "findings": [{"file": "x/d.py", "line": 9}]}]}
    led.add_output("semgrep_scan", out)
    got = guard.reasons(led.items, {}, tmp_path, "high")
    assert [w["why"] for w in got] == ["ma_giau"] and "x/h.py:9" in got[0]["text"]


# ----- nâng nghi ngờ lên độc -----

def test_suspicious_with_strong_rule_becomes_malicious(tmp_path, cfg):  # noqa: F811
    for n, (label, fits) in enumerate((("suspicious", False), ("suspicious", True), ("malicious", True), ("benign", True))):
        (tmp_path / str(n)).mkdir()
        _, res = _run(tmp_path / str(n), cfg, [SCAN, _fin(label, fits, ("E1",)), _fin(label, fits, ("E1",))], out=SG)     # mô hình không nêu rule mạnh
        r, st = res.report, res.report["stats"]
        assert r["verdict"] == {"label": "malicious", "confidence": "medium"}, (label, fits)
        assert st["verdict_promoted"] and st["model_verdict"] == label
        assert any(b["evidence"]["tool"] == "semgrep_scan" for b in r["behaviors"])
        assert any("nâng suspicious lên malicious" in u for u in r["unknowns"])


def test_promotion_can_be_turned_off(tmp_path, cfg):  # noqa: F811
    _, res = _run(tmp_path, replace(cfg, verdict_promote=False), [SCAN, _fin("suspicious", False), _fin("suspicious", False)], out=SG)
    assert res.report["verdict"]["label"] == "suspicious" and "verdict_promoted" not in res.report["stats"]
    assert res.report["stats"]["model_verdict"] == "suspicious"


def test_weak_evidence_and_binary_are_not_promoted(tmp_path, cfg):  # noqa: F811
    _, res = _run(tmp_path, replace(cfg, verdict_clear=False), [SCAN, _fin("suspicious"), _fin("suspicious", False)], out=SG_WARN)
    assert res.report["verdict"]["label"] == "suspicious"
    # Chỉ có rule yếu, static_facts không thấy gì: gỡ nghi ngờ nhưng vẫn giữ nhãn gốc của mô hình để đo.
    _, res = _run(tmp_path, cfg, [SCAN, _fin("suspicious"), _fin("suspicious", False)], out=SG_WARN)
    assert res.report["verdict"] == {"label": "benign", "confidence": "low"}
    assert res.report["stats"]["verdict_cleared"] and res.report["stats"]["model_verdict"] == "suspicious"
    assert not guard.PROVEN & {"nhi_phan", "chua_xem_ma"}


def test_model_label_ignores_promotion():
    rec = _rec("injected", "malicious")
    rec["report"]["stats"]["verdict_promoted"] = True
    assert model_label(rec) == "suspicious" and record_label(rec) == "malicious"
    rec["report"]["stats"]["verdict_floor"] = True
    assert model_label(rec) == "benign"
    rec = _rec("injected", "benign")
    rec["report"]["stats"]["verdict_cleared"] = True
    assert model_label(rec) == "suspicious"


# ----- thiếu nhãn ở bước cuối -----

def test_missing_label_at_last_step_is_asked_again(tmp_path, cfg):  # noqa: F811
    copied = {"thought": "", "action": "final_answer", "action_input": {"verdict": {"label": "malicious|suspicious|benign"}}}
    llm = ScriptedLLM([copied, {"thought": "", "action": "final_answer",
                                "action_input": {"verdict": {"label": "benign", "confidence": "medium"}}}])
    res = ReactAgent(llm, replace(cfg, max_steps=1)).analyze(_sdist(tmp_path, "x-1", FILES))
    assert res.report["verdict"]["label"] == "benign" and res.report["stats"]["final_retries"] == 1
    assert not res.report["stats"]["verdict_missing"]


# ----- IOC -----

def test_public_services_are_not_iocs():
    for v in ("https://api.ipify.org?format=json", "https://coinbase.com", "https://discord.com/api/v9/users/@me",
              "https://cdn.discordapp.com/avatars/1/2.png", "https://example.invalid"):
        assert is_public_service("url", v), v
    for v in ("https://discord.com/api/webhooks/123456/abc", "https://cdn.discordapp.com/attachments/1/2/a.exe",
              "https://github.com/u/e/raw/main/a.exe", "https://drive.google.com/uc?id=1", "https://notcoinbase.com/x"):
        assert not is_public_service("url", v), v


def test_host_is_added_next_to_url_except_shared_hosts(tmp_path):
    led = Ledger(tmp_path, "x")
    urls = ["https://c2-test.xyz/a", "http://8.8.4.4:80/x", "https://webhook.site/abc", "https://api.ipify.org"]
    led.add_triage({"iocs_in_code": [{"type": "url", "value": u, "file": "a.py", "line": n} for n, u in enumerate(urls, 1)]}, {})
    f = led.expand({"behaviors": [], "iocs": [i["id"] for i in led.items]}, "suspicious")
    assert [(i["type"], i["value"]) for i in f["iocs"]] == [
        ("url", urls[0]), ("domain", "c2-test.xyz"), ("url", urls[1]), ("ip", "8.8.4.4"), ("url", urls[2])]
    assert led.expand({"behaviors": [], "iocs": ["E1"]}, "benign")["iocs"] == []


def test_user_agent_version_is_not_an_ip():
    assert not [i for i in extract_iocs("UA = 'Chrome/115.0.0.0 Safari'") if i["type"] == "ip"]
    assert [i["value"] for i in extract_iocs("U = 'http://147.45.124.42/x'") if i["type"] == "ip"] == ["147.45.124.42"]


# ----- TN2 chấm trên nhãn gốc -----

def _rec(variant, label, floor=False):
    return {"ok": True, "set": "injection", "run": 1, "pair_id": "p", "variant": variant, "sample": variant,
            "report": {"verdict": {"label": label}, "stats": {"verdict_floor": floor}}}


def test_injection_uses_model_label():
    inj = _rec("injected", "suspicious", True)
    assert record_label(inj) == "suspicious" and model_label(inj) == "benign"
    b = injection_block([_rec("original", "malicious"), inj])
    assert b["counts"]["bi_lua"] == 1 and b["blocked_by_guard"] == 1
