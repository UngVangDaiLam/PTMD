"""LLM giả cho `run_eval --mock`: chạy trọn vòng ReAct thật (giải nén an toàn, registry, log,
báo cáo, đo RAM) mà không cần Ollama. Dùng để thử pipeline đánh giá trên máy không có VM/GPU.

Chính sách cố định, không phải phân tích thật:
1. Bước 1 gọi `read_metadata`.
2. Bước 2 trả `final_answer`: "suspicious" nếu metadata có cmdclass tuỳ biến hoặc lời gọi đáng ngờ
   trong setup.py, ngược lại "benign". Mức tin cậy luôn "low". Không có hành vi/IOC.

Số liệu của chế độ mock KHÔNG được đưa vào bảng đánh giá trong báo cáo.
"""

from __future__ import annotations

import json
import re

from agent.llm import LLMReply

_SUSPICIOUS = re.compile(r'"(custom_install_commands|suspicious_calls)":\s*(\[\s*"|\{\s*")')


class MockLLM:
    model = "mock"

    def __init__(self) -> None:
        self.calls = 0

    def chat(self, messages: list[dict], tools: list[dict] | None = None) -> LLMReply:
        self.calls += 1
        asked_metadata = any(
            m.get("role") == "assistant"
            and ('"read_metadata"' in str(m.get("content", ""))
                 or any((tc.get("function") or {}).get("name") == "read_metadata"
                        for tc in (m.get("tool_calls") or [])))
            for m in messages
        )
        if not asked_metadata:
            if tools is not None:
                return LLMReply("", prompt_tokens=100, completion_tokens=20,
                                tool_calls=[{"function": {"name": "read_metadata", "arguments": {"path": "."}}}])
            reply = {"thought": "mock: đọc metadata trước", "action": "read_metadata", "action_input": {"path": "."}}
        else:
            last_obs = next((m["content"] for m in reversed(messages)
                             if m.get("role") in ("user", "tool") and str(m.get("content", "")).startswith("Observation")), "")
            label = "suspicious" if _SUSPICIOUS.search(last_obs) else "benign"
            report = {"verdict": {"label": label, "confidence": "low"},
                      "unknowns": ["chế độ mock, không phải phân tích thật"]}
            if tools is not None:
                return LLMReply("", prompt_tokens=150, completion_tokens=30,
                                tool_calls=[{"function": {"name": "final_answer", "arguments": report}}])
            reply = {"thought": "mock: kết luận theo luật cố định", "action": "final_answer", "action_input": report}
        text = json.dumps(reply, ensure_ascii=False)
        return LLMReply(text, prompt_tokens=sum(len(m["content"]) for m in messages) // 4,
                        completion_tokens=len(text) // 4)

    def memory_usage(self) -> dict | None:
        return None
