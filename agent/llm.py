"""Client Ollama qua HTTP API (`/api/chat`), `format="json"`, `temperature=0`.

Chỉ gửi tin nhắn văn bản (đặc trưng đã trích), không bao giờ gửi file mẫu.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Protocol

import requests


@dataclass
class LLMReply:
    content: str
    prompt_tokens: int = 0
    completion_tokens: int = 0
    done_reason: str = ""          # Ollama: "stop" (xong) hoặc "length" (chạm num_predict, bị cắt)
    tool_calls: list[dict] = field(default_factory=list)

    @property
    def tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens


class LLM(Protocol):
    model: str

    def chat(self, messages: list[dict]) -> LLMReply: ...


class OllamaClient:
    def __init__(self, model: str = "qwen2.5:7b", host: str | None = None, temperature: float = 0,
                 num_ctx: int = 8192, timeout_s: int = 600, json_mode: bool = True,
                 num_predict: int | None = 1024, repeat_penalty: float | None = None) -> None:
        self.model = model
        self.host = (host or os.environ.get("OLLAMA_HOST") or "http://127.0.0.1:11434").rstrip("/")
        self.temperature = temperature
        self.num_ctx = num_ctx
        self.timeout_s = timeout_s
        self.json_mode = json_mode
        # giới hạn token sinh mỗi lượt: SLM đôi khi sinh lặp không dừng tới khi hết timeout
        self.num_predict = num_predict
        self.repeat_penalty = repeat_penalty

    def chat(self, messages: list[dict], tools: list[dict] | None = None) -> LLMReply:
        body: dict = {
            "model": self.model,
            "messages": messages,
            "stream": False,
            "options": {"temperature": self.temperature, "num_ctx": self.num_ctx, "seed": 0},
        }
        if self.num_predict:
            body["options"]["num_predict"] = int(self.num_predict)
        if self.repeat_penalty:
            body["options"]["repeat_penalty"] = float(self.repeat_penalty)
        if tools:
            body["tools"] = tools
        elif self.json_mode:
            body["format"] = "json"
        r = requests.post(f"{self.host}/api/chat", json=body, timeout=self.timeout_s)
        r.raise_for_status()
        data = r.json()
        msg = data.get("message", {}) or {}
        tool_calls = msg.get("tool_calls") or []
        return LLMReply(
            content=msg.get("content", "") or "",
            prompt_tokens=int(data.get("prompt_eval_count", 0) or 0),
            completion_tokens=int(data.get("eval_count", 0) or 0),
            done_reason=str(data.get("done_reason", "") or ""),
            tool_calls=list(tool_calls) if isinstance(tool_calls, list) else [],
        )

    def memory_usage(self) -> dict | None:
        """Bộ nhớ của mô hình đang nạp, theo `GET /api/ps` của Ollama (MB).

        `size` là tổng bộ nhớ mô hình, `size_vram` là phần nằm trên GPU; phần còn lại nằm trong RAM.
        Trả None nếu Ollama không trả lời hoặc mô hình đã bị gỡ khỏi bộ nhớ.
        """
        try:
            r = requests.get(f"{self.host}/api/ps", timeout=5)
            r.raise_for_status()
            models = r.json().get("models", []) or []
        except (requests.RequestException, ValueError):
            return None
        for m in models:
            if m.get("name") == self.model or m.get("model") == self.model:
                size, vram = int(m.get("size", 0) or 0), int(m.get("size_vram", 0) or 0)
                mb = 1024 * 1024
                return {"ram_mb": round((size - vram) / mb, 1), "vram_mb": round(vram / mb, 1),
                        "total_mb": round(size / mb, 1)}
        return None

    @classmethod
    def from_config(cls, cfg: dict) -> "OllamaClient":
        llm = cfg.get("llm", {})
        return cls(
            model=llm.get("model", "qwen2.5:7b"),
            host=os.environ.get("OLLAMA_HOST") or llm.get("host"),
            temperature=llm.get("temperature", 0),
            num_ctx=llm.get("num_ctx", 8192),
            json_mode=llm.get("format", "json") == "json",
            num_predict=llm.get("num_predict", 1024),
            timeout_s=int(llm.get("timeout_s", 600)),
            repeat_penalty=llm.get("repeat_penalty"),
        )
