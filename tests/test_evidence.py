"""Test sổ bằng chứng (agent/evidence.py): mã E, chống bịa, báo cáo ngắn -> báo cáo đủ schema."""

from __future__ import annotations

from dataclasses import replace

from agent.evidence import Ledger
from agent.react_loop import ReactAgent
from agent.triage import triage
from tests.test_react_loop import ScriptedLLM, cfg, read_log  # noqa: F401
from tests.test_triage import SUSPICIOUS as _BASE
from tests.test_triage import _pkg, _sdist
from tools import metadata, semgrep_tool
from tools.registry import TOOLS, Registry, ToolSpec

# 198.51.100.x là IP dành cho tài liệu nên bị lọc khỏi IOC; dùng tên miền giả.
URL = "http://beacon.c2-test.xyz/c"
SUSPICIOUS = {k: v.replace("http://198.51.100.7/c", URL) for k, v in _BASE.items()}

SG = {"total_findings": 1, "errors": [], "rules": [
    {"rule": "cmp198-webhook-url", "severity": "ERROR", "message": "Có webhook Discord", "attack": ["T1567"],
     "behavior": "stealer", "count": 1, "findings": [{"file": "x/__init__.py", "line": 4, "code": "requires login"}]}]}


def _ledger(tmp_path):
    root = _pkg(tmp_path / "x", SUSPICIOUS)
    meta = metadata.run({"path": str(root)})
    led = Ledger(root, "x")
    led.add_triage(meta, triage(meta, root))
    return led


def _final(**kw):
    return {"verdict": {"label": "malicious", "confidence": "high"}, "behavior_type": "stealer", **kw}


def test_evidence_has_real_code_and_ids(tmp_path):
    led = _ledger(tmp_path)
    text = led.observe("semgrep_scan", SG, {}, "cũ")
    assert f"requests.post('{URL}'" in text and "requires login" not in text
    assert text.startswith("E") and "x/__init__.py:4" in text
    assert len({i["id"] for i in led.items}) == len(led.items)
    n = len(led.items)
    led.observe("semgrep_scan", SG, {}, "")          # gọi lại không sinh mã mới
    assert len(led.items) == n


def test_unknown_id_and_invented_ioc_are_dropped(tmp_path):
    led = _ledger(tmp_path)
    good = next(i["id"] for i in led.items if i["kind"] == "ioc")
    f = led.expand(_final(behaviors=[{"description": "Gửi dữ liệu ra ngoài", "evidence": [good]},
                                     {"description": "Đào tiền ảo", "evidence": ["E99"]}],
                          iocs=[good, "http://evil.example.net/x"]), "malicious")
    r = ReactAgent.finalize(f, {"read_metadata"}, {"name": "x"}, seen_iocs={URL})
    assert [b["description"] for b in r["behaviors"]] == ["Gửi dữ liệu ra ngoài"]
    assert [i["value"] for i in r["iocs"] if i["type"] == "url"] == [URL]
    assert not any("evil.example.net" in i["value"] for i in r["iocs"])
    assert r["stats"]["unsupported_claims"] == 2
    assert r["behaviors"][0]["evidence"]["file"] == "x/__init__.py" and r["behaviors"][0]["evidence"]["line"] == 4


def test_malicious_without_any_evidence_is_downgraded(tmp_path):
    led = Ledger(tmp_path, "x")
    f = led.expand(_final(behaviors=[{"description": "bịa", "evidence": ["E1"]}]), "malicious")
    assert f["verdict"] == {"label": "suspicious", "confidence": "low"} and f["verdict_unsupported"]


def test_benign_is_kept_but_flagged_when_strong_evidence(tmp_path):
    led = _ledger(tmp_path)
    led.observe("semgrep_scan", SG, {}, "")
    f = led.expand({"verdict": {"label": "benign"}, "behavior_type": "stealer", "behaviors": []}, "benign")
    assert f["verdict"] == {"label": "benign"} and f["family"]["behavior_type"] == "" and f["iocs"] == []
    assert any("cần người xem lại" in u for u in f["unknowns"])


def test_model_attack_yara_and_family_name_are_ignored(tmp_path):
    led = _ledger(tmp_path)
    f = led.expand(_final(attack=[{"id": "T1486"}], yara_rule="rule x {}", family={"name": "Lazarus"}), "malicious")
    assert "attack" not in f and "yara_rule" not in f and f["family"]["name"] == ""


def test_chinese_description_replaced_by_rule_message(tmp_path):
    led = _ledger(tmp_path)
    led.observe("semgrep_scan", SG, {}, "")
    eid = next(i["id"] for i in led.items if i["tool"] == "semgrep_scan")
    f = led.expand(_final(behaviors=[{"description": "发送 webhook", "evidence": eid}]), "malicious")
    assert f["behaviors"][0]["description"] == "Có webhook Discord"


def test_osv_of_other_package_is_not_strong(tmp_path):
    led = Ledger(tmp_path, "my-pkg")
    out = {"osv": {"query": "other==1", "malicious_ids": ["MAL-2024-1"]}, "lookups": {}}
    led.add_output("hash_lookup", out)
    assert led.items == []
    out["osv"]["query"] = "my_pkg==1"
    led.add_output("hash_lookup", out)
    assert led.items[0]["strong"]


def test_code_line_stays_inside_package(tmp_path):
    (tmp_path / "secret.txt").write_text("bi mat", encoding="utf-8")
    root = tmp_path / "pkg"
    root.mkdir()
    assert Ledger(root).code_line("../secret.txt", 1) == ""


def test_semgrep_reads_source_when_not_logged_in(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\nsend(\n    token)\n", encoding="utf-8")
    raw = {"results": [{"check_id": "r", "path": str(tmp_path / "a.py"), "start": {"line": 2}, "end": {"line": 3},
                        "extra": {"severity": "ERROR", "lines": "requires login", "metadata": {}}}]}
    assert semgrep_tool.summarize(raw, tmp_path)["rules"][0]["findings"][0]["code"] == "send( token)"
    raw["results"][0]["path"] = str(tmp_path.parent / "ngoai.py")
    assert semgrep_tool.summarize(raw, tmp_path)["rules"][0]["findings"][0]["code"] == ""


def test_loop_short_report_gets_attack_iocs_and_post_scan(tmp_path, cfg):
    """Mô hình chỉ tra hash rồi kết luận; code tự quét bù để vẫn có ATT&CK, IOC và YARA."""
    calls = []

    def reg_factory(**kw):
        def spec(name, out):
            return ToolSpec(name, "giả", {"path": "."}, lambda i: calls.append(name) or out)
        tools = {**TOOLS,
                 "semgrep_scan": spec("semgrep_scan", SG),
                 "hash_lookup": spec("hash_lookup", {"lookups": {}, "osv": {"query": "x==1", "malicious_ids": ["MAL-2024-9"]}}),
                 "fuzzy_similarity": spec("fuzzy_similarity", {"index_size": 1, "matches": [
                     {"file": "x/__init__.py", "match_sample": "m1", "family": "ho_a", "behavior_type": "stealer"}]}),
                 "yara_generate_test": spec("yara_generate_test", {"tpr": 1.0, "fpr": 0.0, "meets_target": True})}
        return Registry(tools=tools, unavailable={"_": "x"}, **kw)

    llm = ScriptedLLM([
        {"thought": "tra xem đã bị báo cáo chưa", "action": "hash_lookup", "action_input": {"name": "x", "version": "1"}},
        {"thought": "OSV xác nhận", "action": "final_answer",
         "action_input": _final(behaviors=[{"description": "Gửi dữ liệu ra máy chủ lạ", "evidence": ["E1"]}])},
    ])
    res = ReactAgent(llm, replace(cfg, triage=True, max_steps=12), registry_factory=reg_factory).analyze(
        _sdist(tmp_path, "x-1", SUSPICIOUS))
    r, st = res.report, res.report["stats"]
    assert st["steps"] == 2 and st["post_tools"] == ["fuzzy_similarity"]
    # OSV chưa đủ để dừng: code quét mã ngay và mô hình thấy kết quả TRƯỚC khi kết luận.
    assert st["lookup_followup"] == "semgrep_scan" and "bằng chứng trong mã" in st["early_decision"]
    assert "Có webhook Discord" in llm.seen[1][-2]["content"] + llm.seen[1][-1]["content"]
    assert "lookup_only" not in st
    assert calls == ["hash_lookup", "semgrep_scan", "fuzzy_similarity", "yara_generate_test", "yara_generate_test"]
    assert {"T1195.002", "T1567"} <= {a["id"] for a in r["attack"]}
    assert URL in [i["value"] for i in r["iocs"]]
    assert r["family"]["name"] == "ho_a" and r["family"]["behavior_type"] == "stealer" and r["yara_rule"]
    # Lời nhắc dừng sớm không được gợi ý nhãn.
    notice = " ".join(m["content"] for m in llm.seen[1] if "[đủ bằng chứng]" in m["content"])
    assert notice and "verdict malicious" not in notice and "tự kết luận" in notice
    # Bằng chứng phải nằm trong log để eval/metrics đối chiếu được.
    log = {x["action"]: x["observation_summary"] for x in read_log(res.log_path)}
    assert URL in log["read_metadata"] and "E" in log["semgrep_scan"]


def _osv_registry(sg_out, calls):
    def reg_factory(**kw):
        def spec(name, out):
            return ToolSpec(name, "giả", {"path": "."}, lambda i: calls.append(name) or out)
        return Registry(tools={**TOOLS, "semgrep_scan": spec("semgrep_scan", sg_out), "hash_lookup": spec(
            "hash_lookup", {"lookups": {}, "osv": {"query": "x==1", "malicious_ids": ["MAL-2024-9"]}})},
            unavailable={"yara_generate_test": "x", "fuzzy_similarity": "x"}, **kw)
    return reg_factory


OSV_CALL = {"thought": "tra", "action": "hash_lookup", "action_input": {"name": "x", "version": "1"}}
SG_NONE = {"total_findings": 0, "errors": [], "rules": []}


def test_osv_without_code_evidence_does_not_stop(tmp_path, cfg):
    """Semgrep không thấy gì: agent vẫn được đi tiếp, đọc mã xong mới bị yêu cầu kết luận."""
    calls = []
    llm = ScriptedLLM([OSV_CALL,
                       {"thought": "xem mã", "action": "read_file", "action_input": {"path": "x/__init__.py"}},
                       {"thought": "đủ", "action": "final_answer", "action_input": _final(
                           behaviors=[{"description": "Gửi dữ liệu", "evidence": ["E1"]}])}])
    st = ReactAgent(llm, replace(cfg, triage=True, max_steps=12), registry_factory=_osv_registry(SG_NONE, calls)).analyze(
        _sdist(tmp_path, "x-1", SUSPICIOUS)).report["stats"]
    second = "".join(m["content"] for m in llm.seen[1])
    assert "[chưa đủ bằng chứng]" in second and "[đủ bằng chứng]" not in second
    assert "[đủ bằng chứng]" in "".join(m["content"] for m in llm.seen[2])
    assert calls == ["hash_lookup", "semgrep_scan"] and st["steps"] == 3 and "lookup_only" not in st


def test_verdict_from_lookup_only_is_marked(tmp_path, cfg):
    llm = ScriptedLLM([OSV_CALL, {"thought": "OSV nói độc", "action": "final_answer", "action_input": _final(behaviors=[])}])
    r = ReactAgent(llm, replace(cfg, triage=True, max_steps=12), registry_factory=_osv_registry(SG_NONE, [])).analyze(
        _sdist(tmp_path, "x-1", SUSPICIOUS)).report
    assert r["verdict"]["label"] == "malicious" and r["stats"]["lookup_only"]
    assert any("chỉ dựa vào tra cứu" in u for u in r["unknowns"])


def test_no_post_scan_for_benign(tmp_path, cfg):
    called = []

    def reg_factory(**kw):
        return Registry(tools={**TOOLS, "semgrep_scan": ToolSpec("semgrep_scan", "giả", {}, lambda i: called.append(1) or SG)}, **kw)

    llm = ScriptedLLM([{"thought": "ổn", "action": "final_answer", "action_input": {"verdict": {"label": "benign", "confidence": "low"}}}])
    r = ReactAgent(llm, replace(cfg, triage=True), registry_factory=reg_factory).analyze(_sdist(tmp_path, "x-1", SUSPICIOUS)).report
    assert r["verdict"]["label"] == "benign" and not called and "post_tools" not in r["stats"]


def test_osv_can_be_turned_off(tmp_path):
    from tools import hash_lookup
    out = hash_lookup.run({"path": str(tmp_path), "name": "x", "version": "1", "_osv": False, "_offline": True,
                           "_cache_dir": str(tmp_path / "c")})
    assert "skipped" in out["osv"] and not out["osv"].get("malicious_ids")
