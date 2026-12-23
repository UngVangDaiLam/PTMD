"""Test scripts/triage_stats: thống kê triage không dùng LLM."""

from __future__ import annotations

from scripts import triage_stats as ts
from tests.test_triage import BENIGN, SUSPICIOUS, _sdist, gd
from tools.registry import TOOLS, Registry, ToolSpec


def _factory(rule):
    def make(**kw):
        tools = {**TOOLS, "semgrep_scan": ToolSpec("semgrep_scan", "giả", {}, lambda i: {"total_findings": 0, "rules": []}),
                 "guarddog_scan": ToolSpec("guarddog_scan", "giả", {}, lambda i: gd(rule))}
        return Registry(tools=tools, **kw)
    return make


def test_measure_and_render(tmp_path):
    good = ts.measure(_sdist(tmp_path, "hello-1.0", BENIGN), "hello-1.0", "benign", {}, None,
                      registry_factory=_factory("threat-network-reverse-shell"))
    assert good["level"] == "low" and good["stop"] == []      # low: không mở scanner
    arc = _sdist(tmp_path, "x-1", SUSPICIOUS)
    bad = ts.measure(arc, "x-1", "malicious", {}, None, registry_factory=_factory("threat-network-reverse-shell"))
    assert bad["level"] == "high" and len(bad["stop"]) == 1
    cap = ts.measure(arc, "x-1", "benign", {}, None, registry_factory=_factory("capability-process-spawn"))
    assert cap["stop"] == [] and cap["errors"] == []
    md = ts.render([good, bad, cap], scan=True)
    assert "| malicious | 1 | 0 | 0 | 1 | 0 | 1 | 0 |" in md and "- không có" in md


def test_refuses_malware_outside_vm(monkeypatch, capsys):
    monkeypatch.delenv("CMP198_SANDBOX", raising=False)
    assert ts.main(["--sets", "malicious"]) == 3
    assert "Từ chối" in capsys.readouterr().err
