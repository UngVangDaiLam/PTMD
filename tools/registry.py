"""Allowlist tool của agent. Agent CHỈ gọi được tool có tên trong `TOOLS`;
không có tool chạy shell tuỳ ý (CLAUDE.md mục 2).

Registry còn làm hai việc an toàn trước khi gọi tool:
1. Bỏ mọi khoá bắt đầu bằng "_" trong action_input của mô hình (khoá nội bộ như
   `_guarddog_bin`, `_timeout_s` chỉ do cấu hình đặt), rồi mới thêm cấu hình.
2. Ép `path` nằm trong thư mục gói đã giải nén (chặn `../`, đường dẫn tuyệt đối).

Tool cần dữ liệu dựng trước (chỉ mục fuzzy, bộ mẫu cho YARA) mà chưa có thì bị
ẩn khỏi prompt của lần chạy đó (`unavailable`). Mô hình vẫn gọi thì nhận thông báo "chưa sẵn
sàng", không tính là lỗi tool và không phải bằng chứng.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from tools import (
    decode_string,
    fuzzy,
    guarddog_tool,
    hash_lookup,
    metadata,
    read_file,
    semgrep_tool,
    static_facts,
    typosquat,
    yara_tool,
)


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    input_schema: dict
    run: Callable[[dict], dict]


TOOLS: dict[str, ToolSpec] = {
    m.NAME: ToolSpec(m.NAME, m.DESCRIPTION, m.INPUT_SCHEMA, m.run)
    for m in (metadata, typosquat, guarddog_tool, semgrep_tool, read_file, decode_string,
              hash_lookup, fuzzy, yara_tool, static_facts)
}
# Tool chỉ do code gọi sau khi đã có kết luận: không giới thiệu cho mô hình, để không đổi cách mô hình suy luận.
INTERNAL_TOOLS = {static_facts.NAME}


def tool_config_from(cfg: dict) -> dict[str, dict]:
    """Ánh xạ mục `tools` / `extract` của config.yaml thành tham số nội bộ (khoá "_") cho từng tool."""
    t = (cfg or {}).get("tools", {})
    root = Path(__file__).resolve().parent.parent

    def p(v: object, default: str) -> str:
        q = Path(str(v or default))
        return str(q if q.is_absolute() else root / q)

    pw = (cfg or {}).get("extract", {}).get("sample_zip_password")
    hl, yr, sg = t.get("hash_lookup", {}), t.get("yara", {}), t.get("semgrep", {})
    sg_cfgs = sg.get("config") or ["rules/semgrep"]
    if isinstance(sg_cfgs, str):
        sg_cfgs = [sg_cfgs]
    return {
        "guarddog_scan": {"_timeout_s": t.get("guarddog", {}).get("timeout_s", 300)},
        "semgrep_scan": {"_timeout_s": sg.get("timeout_s", 300), "_configs": [p(c, c) for c in sg_cfgs]},
        "read_file": {"_max_lines": t.get("read_file", {}).get("max_lines", 200)},
        "check_typosquat": {"_top_list": p((cfg or {}).get("paths", {}).get("top_packages"),
                                           "data/top_pypi_packages.txt")},
        "hash_lookup": {"_cache_dir": p(hl.get("cache_dir"), ".cache/hash_lookup"),
                        "_vt_rpm": hl.get("virustotal_rpm", 4), "_ttl_days": hl.get("cache_ttl_days", 7),
                        "_offline": bool(hl.get("offline", False)), "_osv": bool(hl.get("osv", True)),
                        "_pypi": bool(hl.get("pypi", True))},
        "fuzzy_similarity": {"_index": p(t.get("fuzzy", {}).get("index"), "data/fuzzy_index.json")},
        "yara_generate_test": {"_malicious_dir": p(yr.get("malicious_dir"), "data/malicious"),
                               "_benign_dir": p(yr.get("benign_dir"), "data/benign"),
                               "_ground_truth": p((cfg or {}).get("paths", {}).get("ground_truth"),
                                                  "data/ground_truth"),
                               "_tune_malicious_dir": p(yr.get("tune_malicious_dir"), "data/train/malicious"),
                               "_tune_benign_dir": p(yr.get("tune_benign_dir"), "data/train/benign"),
                               "_tune_ground_truth": p(yr.get("tune_ground_truth"), "data/train/ground_truth"),
                               "_password": pw or ""},
    }


def _has_samples(d: object) -> bool:
    from tools.samples import iter_samples
    return any(True for _ in iter_samples(Path(str(d))))


def readiness(tool_config: dict[str, dict]) -> dict[str, str]:
    """{tên tool: lý do chưa sẵn sàng}. Chỉ xét tool có cấu hình đường dẫn (lần chạy thật dùng
    tool_config_from nên luôn có); thiếu cấu hình thì coi là sẵn sàng."""
    out: dict[str, str] = {}
    idx = tool_config.get("fuzzy_similarity", {}).get("_index")
    if idx and not fuzzy.load_index(Path(idx)):
        out["fuzzy_similarity"] = "chỉ mục fuzzy trống hoặc chưa dựng (python -m tools.fuzzy build)"
    y = tool_config.get("yara_generate_test", {})
    if y:
        if yara_tool.yara is None:
            out["yara_generate_test"] = "chưa cài yara-python"
        elif not _has_samples(y.get("_malicious_dir", "")) or not _has_samples(y.get("_benign_dir", "")):
            out["yara_generate_test"] = "bộ mẫu độc hoặc bộ gói sạch còn trống, không đo được TPR/FPR"
    return out


class PathEscapeError(ValueError):
    pass


# Mô tả rút gọn đưa vào system prompt (SLM có ctx 8192: system prompt dài làm phải cắt lịch sử sớm).
SHORT_DESCRIPTIONS = {
    "read_metadata": ("Đọc setup.py (AST, không chạy), pyproject, setup.cfg, PKG-INFO: tên, phiên bản, cmdclass, "
                      "danh sách file, import và lời gọi đáng ngờ. Gọi đầu tiên.", {"path": "'.'"}),
    "check_typosquat": ("So tên gói với gói PyPI phổ biến (offline).", {"name": "tên gói (tuỳ chọn)"}),
    "guarddog_scan": ("Quét bằng GuardDog; trả rule bị kích hoạt kèm file:dòng.", {"path": "'.'"}),
    "semgrep_scan": ("Quét bằng rule Semgrep tự viết (cmdclass gọi mạng, exec base64, gửi env/thông tin máy, "
                     "tải rồi chạy, webhook, credential); kèm gợi ý ATT&CK, loại hành vi.", {"path": "'.'"}),
    "read_file": ("Đọc đoạn file có số dòng, kèm IOC trong đoạn đó.",
                  {"path": "file", "start_line": "mặc định 1", "max_lines": "mặc định 80"}),
    "decode_string": ("Giải base64/hex/zlib/rot13/... một chuỗi; chỉ để đọc, không chạy.",
                      {"data": "chuỗi", "methods": "\"auto\" hoặc danh sách"}),
    "hash_lookup": ("Tra hash/tên gói trên VirusTotal (chỉ hash), OTX, OSV (MAL-), PyPI.",
                    {"name": "tên gói", "version": "phiên bản"}),
    "fuzzy_similarity": ("So ssdeep/TLSH với mẫu độc đã biết họ.", {"path": "'.'"}),
    "yara_generate_test": ("Biên dịch luật YARA, chạy trên gói, bộ độc, bộ sạch; trả TPR/FPR. "
                           "Tên CMP198_PyPI_<họ>, mục tiêu TPR≥0.9, FPR=0.",
                           {"rule": "toàn văn luật", "family": "họ/loại hành vi (tuỳ chọn)"}),
}


def resolve_in_root(root: Path, p: object) -> Path:
    """Đường dẫn tương đối so với gốc gói; không cho thoát ra ngoài."""
    raw = str(p if p not in (None, "") else ".").replace("\\", "/")
    root_r = root.resolve()
    target = (root_r / raw.lstrip("/")).resolve() if not Path(raw).is_absolute() else Path(raw).resolve()
    if target != root_r and root_r not in target.parents:
        raise PathEscapeError(f"đường dẫn nằm ngoài thư mục gói: {p}")
    return target


def strip_extra_prefix(root: Path, p: object) -> Path | None:
    """Đường dẫn mô hình đưa có thừa tiền tố thư mục (vd. `tmp/tmpXXXX/uus/uus-912.6` trong khi gốc gói
    đã là `uus-912.6`): bỏ dần các thư mục đầu tới khi được đường dẫn có thật trong gói. Chỉ quy về
    chính gốc gói khi thành phần cuối trùng tên thư mục gốc."""
    parts = [x for x in str(p or "").replace("\\", "/").split("/") if x not in ("", ".")]
    if ".." in parts:
        return None
    root_r = root.resolve()
    for i in range(1, len(parts)):
        cand = (root_r / "/".join(parts[i:])).resolve()
        if root_r in cand.parents and cand.exists():
            return cand
    if parts and parts[-1] == root_r.name:
        return root_r
    return None


def match_suffix(root: Path, p: object, limit: int = 5000) -> Path | None:
    """Mô hình hay gõ thiếu hoặc thừa tiền tố thư mục (vd. `uus-912.6/main.py` trong khi file nằm ở
    `main.py`, hoặc ngược lại). Trả file DUY NHẤT trong gói mà đường dẫn tương đối của nó và đường
    dẫn mô hình đưa khớp nhau ở phần đuôi theo từng thư mục; nhiều file khớp thì không đoán."""
    raw = str(p or "").replace("\\", "/").strip().lstrip("./").strip("/")
    if not raw:
        return None
    root_r = root.resolve()
    want = raw.split("/")
    hits = []
    for i, f in enumerate(root_r.rglob("*")):
        if i >= limit:
            break
        if not f.is_file() or f.is_symlink():
            continue
        rel = f.relative_to(root_r).parts
        n = min(len(rel), len(want))
        if n and list(rel[-n:]) == want[-n:] and (n == len(rel) or n == len(want)):
            hits.append(f)
    return hits[0] if len(hits) == 1 else None


@dataclass
class ToolResult:
    ok: bool
    output: dict
    ms: int


_INT_PARAMS = {"start_line", "max_lines"}
_BOOL_PARAMS = {"include_files"}

FINAL_ANSWER_TOOL: dict = {
    "type": "function",
    "function": {
        "name": "final_answer",
        "description": (
            "Kết thúc phân tích và nộp báo cáo JSON cuối cùng. CHỈ gọi sau khi đã kiểm tra bằng "
            "read_metadata và các tool phù hợp."
        ),
        "parameters": {
            "type": "object",
            "required": ["verdict"],
            "properties": {
                "package": {"type": "object", "description": "{\"name\": \"...\", \"version\": \"...\"}"},
                "verdict": {
                    "type": "object",
                    "description": "{\"label\": \"malicious|suspicious|benign\", \"confidence\": \"high|medium|low\"}",
                },
                "family": {"type": "object", "description": "họ/loại hành vi và nguồn nếu độc"},
                "behaviors": {"type": "array", "description": "danh sách hành vi kèm evidence từ tool"},
                "iocs": {"type": "array", "description": "danh sách IOC kèm evidence từ tool"},
                "attack": {"type": "array", "description": "kỹ thuật MITRE ATT&CK kèm evidence"},
                "yara_rule": {"type": "string", "description": "luật YARA đã kiểm tra bằng yara_generate_test"},
                "unknowns": {"type": "array", "description": "điểm chưa rõ (không bịa)"},
            },
        },
    },
}


@dataclass
class Registry:
    root: Path
    tools: dict[str, ToolSpec] = field(default_factory=lambda: dict(TOOLS))
    tool_config: dict[str, dict] = field(default_factory=dict)  # {tool_name: {"_timeout_s": ..}}
    runtime: dict = field(default_factory=dict)  # thông tin của lần chạy, vd. {"_package_sha256": ...}
    unavailable: dict[str, str] = field(default_factory=dict)  # {tên tool: lý do}; để trống -> tự kiểm tra

    def __post_init__(self) -> None:
        if not self.unavailable:
            self.unavailable = {k: v for k, v in readiness(self.tool_config).items() if k in self.tools}

    def names(self) -> list[str]:
        return [n for n in self.tools if n not in self.unavailable]

    def describe(self) -> str:
        lines = []
        for t in self.tools.values():
            if t.name in self.unavailable or t.name in INTERNAL_TOOLS:
                continue
            desc, schema = SHORT_DESCRIPTIONS.get(t.name, (t.description, t.input_schema))
            args = ", ".join(f'"{k}": {v}' for k, v in schema.items())
            lines.append(f"- {t.name}: {desc} Input: {{{args}}}")
        return "\n".join(lines)

    def ollama_tools(self, include_final: bool = True) -> list[dict]:
        """Chuyển danh sách tool allowlist sang schema `tools` cho Ollama `/api/chat`."""
        out = []
        for t in self.tools.values():
            if t.name in INTERNAL_TOOLS:
                continue
            props = {}
            for k, desc in t.input_schema.items():
                ptype = "integer" if k in _INT_PARAMS else "boolean" if k in _BOOL_PARAMS else "string"
                props[k] = {"type": ptype, "description": str(desc)}
            out.append({
                "type": "function",
                "function": {
                    "name": t.name,
                    "description": t.description,
                    "parameters": {"type": "object", "properties": props},
                },
            })
        if include_final:
            out.append(FINAL_ANSWER_TOOL)
        return out

    def call(self, name: str, action_input: object) -> ToolResult:
        t0 = time.perf_counter()
        spec = self.tools.get(name)
        if spec is None:
            return ToolResult(False, {"error": f"tool '{name}' không có trong allowlist: {self.names()}"}, 0)
        if name in self.unavailable:
            return ToolResult(False, {"unavailable": f"tool '{name}' chưa sẵn sàng trong lần chạy này: "
                                                     f"{self.unavailable[name]}. Đây KHÔNG phải bằng chứng lành "
                                                     "hay độc; đừng gọi lại, dùng tool khác."}, 0)
        if action_input is None:
            action_input = {}
        if not isinstance(action_input, dict):
            return ToolResult(False, {"error": "action_input phải là object JSON"}, 0)
        args = {k: v for k, v in action_input.items() if not str(k).startswith("_")}
        resolved_note = None
        try:
            args["path"] = str(resolve_in_root(self.root, args.get("path")))
        except PathEscapeError as e:
            return ToolResult(False, {"error": str(e)}, 0)
        if not Path(args["path"]).exists():
            hit = strip_extra_prefix(self.root, action_input.get("path"))
            if hit is not None:
                args["path"] = str(hit)
                resolved_note = hit.relative_to(self.root.resolve()).as_posix() or "."
        if name == "read_file" and not Path(args["path"]).is_file():
            hit = match_suffix(self.root, action_input.get("path"))
            if hit is not None:
                args["path"] = str(hit)
                resolved_note = hit.relative_to(self.root.resolve()).as_posix()
        args.update(self.runtime)
        if name == "decode_string":
            args["_root"] = str(self.root.resolve())     # để lấy chuỗi đầy đủ trong gói khi mô hình chỉ thấy bản cắt ngắn
        args.update(self.tool_config.get(name, {}))
        try:
            out = spec.run(args)
        except Exception as e:  # tool lỗi -> trả vào Observation, không crash vòng lặp
            out = {"error": f"{type(e).__name__}: {e}"}
        ms = int((time.perf_counter() - t0) * 1000)
        if not isinstance(out, dict):
            out = {"error": "tool trả về không phải dict"}
        if resolved_note and "error" not in out:
            out = {"resolved_path": resolved_note, **out}
        return ToolResult("error" not in out, self._relativize(out), ms)

    def _relativize(self, out: dict) -> dict:
        """Không lộ đường dẫn thư mục tạm cho mô hình (giữ log gọn, ổn định giữa các lần chạy)."""
        root_s = str(self.root.resolve())
        def fix(v: object) -> object:
            if isinstance(v, str):
                return v.replace(root_s + "\\", "").replace(root_s + "/", "").replace(root_s, ".")
            if isinstance(v, list):
                return [fix(x) for x in v]
            if isinstance(v, dict):
                return {k: fix(x) for k, x in v.items()}
            return v
        return fix(out)  # type: ignore[return-value]
