"""Test hỗ trợ native tool calling của Ollama và script so sánh với tự parse JSON."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent.llm import LLMReply, OllamaClient
from agent.react_loop import AgentConfig, ReactAgent, parse_native_reply
from eval.compare_tool_calling import run_comparison
from eval.run_eval import discover
from tests.test_react_loop import fake_registry, make_sdist
from tools.registry import Registry
from tools.samples import load_ground_truth


class ScriptedNativeLLM:
    model = "scripted-native"

    def __init__(self, replies: list[LLMReply]) -> None:
        self.replies = list(replies)
        self.seen_messages: list[list[dict]] = []
        self.seen_tools: list[list[dict] | None] = []

    def chat(self, messages: list[dict], tools: list[dict] | None = None) -> LLMReply:
        self.seen_messages.append([dict(m) for m in messages])
        self.seen_tools.append(tools)
        return self.replies.pop(0)


def test_registry_ollama_tools_schema(tmp_path):
    tools = Registry(root=tmp_path).ollama_tools(include_final=True)
    names = {t["function"]["name"] for t in tools}
    assert {"read_metadata", "read_file", "hash_lookup", "final_answer"} <= names
    rf = next(t["function"] for t in tools if t["function"]["name"] == "read_file")
    assert rf["parameters"]["properties"]["start_line"]["type"] == "integer"


def test_ollama_client_sends_tools_and_parses_tool_calls(monkeypatch):
    captured = {}

    class FakeResp:
        def raise_for_status(self):
            return None

        def json(self):
            return {
                "message": {
                    "content": "",
                    "tool_calls": [{"function": {"name": "read_metadata", "arguments": {"path": "."}}}],
                },
                "prompt_eval_count": 50,
                "eval_count": 10,
            }

    def fake_post(url, json=None, timeout=None):
        captured["body"] = json
        return FakeResp()

    monkeypatch.setattr("requests.post", fake_post)
    c = OllamaClient(model="qwen2.5:7b")
    tools = Registry(root=Path(".")).ollama_tools()
    rep = c.chat([{"role": "user", "content": "hi"}], tools=tools)
    assert "tools" in captured["body"] and "format" not in captured["body"]
    assert rep.tool_calls[0]["function"]["name"] == "read_metadata"
    assert rep.tokens == 60


def test_parse_native_reply_variants():
    r1 = LLMReply("", tool_calls=[{"function": {"name": "read_metadata", "arguments": '{"path": "."}'}}])
    act1, used1 = parse_native_reply(r1)
    assert used1 and act1["action"] == "read_metadata" and act1["action_input"] == {"path": "."}

    r2 = LLMReply(json.dumps({"verdict": {"label": "benign", "confidence": "high"}}))
    act2, used2 = parse_native_reply(r2)
    assert not used2 and act2["action"] == "final_answer" and act2["action_input"]["verdict"]["label"] == "benign"

    with pytest.raises(ValueError):
        parse_native_reply(LLMReply("không phải json"))


def test_react_agent_native_tool_calling_loop(tmp_path):
    arc = make_sdist(tmp_path, tmp_path / "M", name="demo-1.0")
    (tmp_path / "temp").mkdir()
    cfg = AgentConfig(max_steps=5, native_tool_calling=True,
                      logs_dir=tmp_path / "logs", reports_dir=tmp_path / "reports",
                      temp_root=tmp_path / "temp")
    llm = ScriptedNativeLLM([
        LLMReply("đọc metadata", 100, 15,
                 tool_calls=[{"function": {"name": "read_metadata", "arguments": {"path": "."}}}]),
        LLMReply("", 120, 20,
                 tool_calls=[{"function": {"name": "final_answer", "arguments": {
                     "verdict": {"label": "malicious", "confidence": "high"},
                     "behaviors": [{"description": "cmdclass", "evidence": {"tool": "read_metadata", "file": "setup.py", "line": 1}}],
                 }}}]),
    ])
    res = ReactAgent(llm, cfg, registry_factory=fake_registry).analyze(arc)
    r = res.report
    assert r["verdict"] == {"label": "malicious", "confidence": "high"}
    assert r["package"]["name"] == "reqeusts" and r["stats"]["tool_calls"] == 1
    assert llm.seen_tools[0] is not None
    # Observation ở chế độ native phải dùng role="tool" và vẫn bọc <data>
    tool_msg = llm.seen_messages[1][-1]
    assert tool_msg["role"] == "tool" and "<data>" in tool_msg["content"]


def test_compare_tool_calling_mock(tmp_path, monkeypatch):
    data_dir = tmp_path / "data"
    (data_dir / "benign").mkdir(parents=True)
    (data_dir / "ground_truth").mkdir(parents=True)
    arc = make_sdist(data_dir / "benign", tmp_path / "M", name="cleanpkg-1.0")
    (data_dir / "ground_truth" / "cleanpkg-1.0.json").write_text(
        json.dumps({"verdict": {"label": "benign"}}), encoding="utf-8"
    )
    samples, _ = discover(data_dir, data_dir / "ground_truth", ["benign"])
    gt_map = load_ground_truth(data_dir / "ground_truth")
    out_dir = tmp_path / "cmp_out"

    monkeypatch.setattr("eval.compare_tool_calling.PROJECT_ROOT", tmp_path)
    monkeypatch.setattr("eval.run_eval.PROJECT_ROOT", tmp_path)
    summary = run_comparison({}, samples, gt_map, out_dir, runs=1, mock=True, sets=["benign"], progress=lambda _: None)

    assert (out_dir / "comparison.json").is_file()
    assert (out_dir / "comparison.md").is_file()
    assert summary["modes"]["json_parse"]["ok"] == 1
    assert summary["modes"]["native_tools"]["ok"] == 1
    assert summary["modes"]["native_tools"]["format_errors_total"] == 0
