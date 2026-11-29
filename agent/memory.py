"""Đo RAM đỉnh (peak memory) của một lần phân tích, cho `stats` (CLAUDE.md mục 8, nhóm "Hiệu quả").

Hai con số khác nhau, ghi riêng:

- `ram_peak_mb`: RSS đỉnh của tiến trình agent CỘNG các tiến trình con (guarddog, semgrep...),
  lấy mẫu mỗi `interval_s` giây bằng một thread nền trong lúc `analyze()` chạy. Đo theo từng lần
  chạy, nên `run_eval` chạy nhiều mẫu trong cùng một tiến trình vẫn ra số riêng cho từng mẫu.
- `llm_ram_mb` / `llm_vram_mb`: bộ nhớ mô hình đang nạp trong Ollama, lấy từ `/api/ps`
  (xem `OllamaClient.memory_usage`). Ollama là tiến trình riêng nên không nằm trong `ram_peak_mb`.
  Đây là số cần cho thí nghiệm so sánh qwen2.5:3b và 7b.

Cần `psutil` để đo cả tiến trình con và chạy được trên Windows. Không có `psutil` thì lùi về
`resource.getrusage` (chỉ Linux/macOS): số đó là đỉnh từ lúc tiến trình khởi động, KHÔNG phải
riêng lần chạy này, nên `ram_source` ghi rõ "ru_maxrss" để người đọc kết quả biết.
"""

from __future__ import annotations

import sys
import threading

MB = 1024 * 1024


def _psutil():
    try:
        import psutil
        return psutil
    except ImportError:
        return None


class PeakMemory:
    """Context manager: `with PeakMemory() as pm: ...` rồi đọc `pm.result()`."""

    def __init__(self, interval_s: float = 0.05) -> None:
        self.interval_s = interval_s
        self.peak_total = 0        # agent + tiến trình con, byte
        self.peak_self = 0         # chỉ tiến trình agent, byte
        self.samples = 0
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._ps = _psutil()
        self._proc = self._ps.Process() if self._ps else None

    # ----- lấy mẫu -----
    def sample(self) -> None:
        if self._proc is None:
            return
        ps = self._ps
        try:
            own = self._proc.memory_info().rss
        except ps.Error:
            return
        kids = 0
        try:
            children = self._proc.children(recursive=True)
        except ps.Error:
            children = []
        for c in children:
            try:
                kids += c.memory_info().rss
            except ps.Error:   # tiến trình con vừa thoát
                continue
        self.peak_self = max(self.peak_self, own)
        self.peak_total = max(self.peak_total, own + kids)
        self.samples += 1

    def _run(self) -> None:
        while not self._stop.wait(self.interval_s):
            self.sample()

    def __enter__(self) -> "PeakMemory":
        self.sample()
        if self._proc is not None:
            self._thread = threading.Thread(target=self._run, name="peak-memory", daemon=True)
            self._thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2)
        self.sample()

    # ----- kết quả -----
    def result(self) -> dict:
        if self._proc is not None:
            return {"ram_peak_mb": round(self.peak_total / MB, 1),
                    "ram_agent_peak_mb": round(self.peak_self / MB, 1),
                    "ram_source": "psutil"}
        return _rusage_fallback()


def _rusage_fallback() -> dict:
    try:
        import resource
    except ImportError:   # Windows không có psutil
        return {"ram_peak_mb": None, "ram_agent_peak_mb": None, "ram_source": "none"}
    unit = 1 if sys.platform == "darwin" else 1024   # macOS trả byte, Linux trả KB
    own = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * unit
    kids = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss * unit
    # RUSAGE_CHILDREN là đỉnh của tiến trình con lớn nhất, không phải tổng; cộng lại là cận trên.
    return {"ram_peak_mb": round((own + kids) / MB, 1), "ram_agent_peak_mb": round(own / MB, 1),
            "ram_source": "ru_maxrss"}


def llm_memory(llm: object) -> dict:
    """Hỏi client LLM bộ nhớ của mô hình (nếu client hỗ trợ). Lỗi thì trả None, không làm hỏng lần chạy."""
    fn = getattr(llm, "memory_usage", None)
    if not callable(fn):
        return {"llm_ram_mb": None, "llm_vram_mb": None}
    try:
        m = fn() or {}
    except Exception:
        m = {}
    return {"llm_ram_mb": m.get("ram_mb"), "llm_vram_mb": m.get("vram_mb")}
