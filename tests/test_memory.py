"""Test đo RAM đỉnh (agent/memory.py) và bộ nhớ mô hình Ollama (OllamaClient.memory_usage)."""

from __future__ import annotations

import subprocess
import sys
import time

import pytest

from agent import memory
from agent.llm import OllamaClient
from agent.memory import PeakMemory, llm_memory

psutil = pytest.importorskip("psutil")


def test_peak_catches_allocation_in_process():
    with PeakMemory(interval_s=0.01) as pm:
        before = pm.peak_self
        blob = bytearray(60 * 1024 * 1024)
        for i in range(0, len(blob), 4096):   # chạm từng trang để RSS tăng thật
            blob[i] = 1
        time.sleep(0.1)
        del blob
    r = pm.result()
    assert r["ram_source"] == "psutil"
    assert pm.peak_self - before >= 50 * 1024 * 1024
    assert r["ram_peak_mb"] >= r["ram_agent_peak_mb"] > 0


def test_peak_includes_child_process():
    code = "b = bytearray(80 * 1024 * 1024)\nfor i in range(0, len(b), 4096): b[i] = 1\nimport time; time.sleep(0.6)"
    with PeakMemory(interval_s=0.02) as pm:
        subprocess.run([sys.executable, "-c", code], check=True)
    r = pm.result()
    assert r["ram_peak_mb"] - r["ram_agent_peak_mb"] >= 70


def test_fallback_without_psutil(monkeypatch):
    monkeypatch.setattr(memory, "_psutil", lambda: None)
    with PeakMemory() as pm:
        pass
    r = pm.result()
    if sys.platform == "win32":
        assert r["ram_source"] == "none" and r["ram_peak_mb"] is None
    else:
        assert r["ram_source"] == "ru_maxrss" and r["ram_peak_mb"] > 0


class _Resp:
    def __init__(self, body, status=200):
        self._b, self.status_code = body, status

    def raise_for_status(self):
        if self.status_code != 200:
            import requests
            raise requests.HTTPError(str(self.status_code))

    def json(self):
        return self._b


def test_ollama_memory_usage(monkeypatch):
    gib = 1024 ** 3
    body = {"models": [{"name": "other:1b", "size": gib, "size_vram": 0},
                       {"name": "qwen2.5:7b", "model": "qwen2.5:7b", "size": 6 * gib, "size_vram": 4 * gib}]}
    seen = []
    monkeypatch.setattr("agent.llm.requests.get", lambda url, timeout: seen.append(url) or _Resp(body))
    m = OllamaClient(model="qwen2.5:7b", host="http://ollama:11434").memory_usage()
    assert seen == ["http://ollama:11434/api/ps"]
    assert m == {"ram_mb": 2048.0, "vram_mb": 4096.0, "total_mb": 6144.0}
    assert llm_memory(OllamaClient(model="qwen2.5:3b", host="http://ollama:11434")) == \
        {"llm_ram_mb": None, "llm_vram_mb": None}   # mô hình không nạp


def test_ollama_memory_usage_unreachable(monkeypatch):
    import requests

    def boom(url, timeout):
        raise requests.ConnectionError("down")
    monkeypatch.setattr("agent.llm.requests.get", boom)
    assert OllamaClient().memory_usage() is None


def test_llm_memory_tolerates_clients():
    class NoMethod:
        model = "x"

    class Broken:
        model = "x"

        def memory_usage(self):
            raise RuntimeError("lỗi")

    class Good:
        model = "x"

        def memory_usage(self):
            return {"ram_mb": 10.0, "vram_mb": 0.0}

    assert llm_memory(NoMethod()) == {"llm_ram_mb": None, "llm_vram_mb": None}
    assert llm_memory(Broken()) == {"llm_ram_mb": None, "llm_vram_mb": None}
    assert llm_memory(Good()) == {"llm_ram_mb": 10.0, "llm_vram_mb": 0.0}
