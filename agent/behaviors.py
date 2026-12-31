"""Viết lại phần hành vi của báo cáo cuối (không dùng LLM).

Mô hình 7B hay gộp cả gói vào một câu chung ("chạy lệnh hệ thống khi cài") dù `static_facts` đã thấy từng kỹ thuật kèm file và
dòng. Module này ghép các kỹ thuật rời đó thành câu theo việc mã làm: giấu mã, tải về rồi chạy, thu thập rồi gửi đi, mở shell,
tự khởi động lại... Mỗi câu trỏ tới đúng bằng chứng, có `added_by: agent` để phân biệt với câu của mô hình.

Gói kết luận sạch thì `behaviors` để trống: đó là chỗ ghi hành vi đáng ngờ; điều mô hình thấy chuyển sang `unknowns`.
"""

from __future__ import annotations

from pathlib import PurePosixPath
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from agent.evidence import Ledger

# Thứ bị thu thập, đọc theo thứ tự này trong câu.
_COLLECT = {"T1082": "thông tin máy (hostname, hệ điều hành, IP, thư mục)", "T1033": "tên người dùng",
            "T1552.001": "biến môi trường, token và file chứa tài khoản", "T1552.003": "lịch sử lệnh shell",
            "T1552.004": "khoá SSH hoặc khoá riêng", "T1552.005": "tài khoản từ metadata của máy chủ đám mây",
            "T1555.003": "mật khẩu, cookie của trình duyệt", "T1005": "file dữ liệu trên máy", "T1003": "bộ nhớ tiến trình",
            "T1113": "ảnh chụp màn hình", "T1115": "nội dung clipboard", "T1056.001": "phím gõ"}
# Đọc thông tin máy hay biến môi trường mà không gửi đi thì gói nào cũng làm; chỉ các mục này đáng nêu khi đứng riêng.
_ALONE = ("T1552.003", "T1552.004", "T1552.005", "T1555.003", "T1005", "T1003", "T1113", "T1115", "T1056.001")
_SEND = {"T1567": "qua webhook hoặc bot", "T1041": "tới máy chủ bên ngoài", "T1048.003": "qua truy vấn DNS"}
_PERSIST = {"T1547.001": "khoá Run hoặc thư mục Startup của Windows", "T1053.003": "cron", "T1053.005": "Task Scheduler",
            "T1543.001": "LaunchAgent", "T1543.002": "systemd"}
_WITH = {"T1059.001": "PowerShell", "T1059.004": "shell", "T1059.005": "VBScript", "T1059.007": "JavaScript (node, bun)",
         "T1197": "bitsadmin"}
_SINGLE = {"T1496": "tải và chạy trình đào tiền mã hoá",
           "T1070.004": "tự xoá file của mình sau khi chạy để xoá dấu vết"}


def _where(file: str) -> str:
    name = PurePosixPath(file).name
    if name == "setup.py":
        return "Khi cài gói (setup.py)"
    return "Mỗi lần mở Python (file .pth)" if name.endswith(".pth") else f"Trong {name}"


def _join(xs: list[str]) -> str:
    return xs[0] if len(xs) == 1 else ", ".join(xs[:-1]) + " và " + xs[-1]


def from_facts(ledger: Ledger, alone: bool = False) -> list[dict]:
    """Câu hành vi dựng từ kỹ thuật mà static_facts tìm thấy, mỗi loại việc một câu. `alone`: mô hình không nêu được gì, nên ghi
    cả dấu hiệu chung ("chạy lệnh bằng shell")."""
    from agent.evidence import _host, is_public_service
    facts = {i["label"].split(" ", 1)[0]: i for i in ledger.items if i["kind"] == "fact"}
    ran = [i for i in ledger.items if i["kind"] == "layer" and i["label"] == "lớp mã đã gỡ"]
    out: list[dict] = []

    def urls(file: str) -> list[str]:
        return [str(i["value"]) for i in ledger.items if i["kind"] == "ioc" and i["tool"] == "static_facts" and i["file"] == file
                and i["ioc_type"] in ("url", "webhook") and not is_public_service(i["ioc_type"], i["value"])
                and not ledger.only_in_docs(file, str(i["value"]))]

    def host(file: str) -> str:
        """Máy chủ duy nhất nằm trong cùng file; có nhiều hơn một thì không đoán là cái nào."""
        hs = {h for u in urls(file) if (h := _host(u))}
        return next(iter(hs)) if len(hs) == 1 else ""

    def channel(tid: str) -> str:
        if tid == "T1567":
            us = urls(facts[tid]["file"])
            named = [n for k, n in (("/api/webhooks/", "webhook Discord"), ("api.telegram.org", "bot Telegram")) if any(k in u for u in us)]
            if named:
                return "qua " + " và ".join(named)
        return _SEND[tid]

    def say(text: str, ids: list[str]) -> None:
        got = [facts[t] for t in ids if t in facts]
        out.append({"description": f"{_where(got[0]['file'])}: {text}", "evidence": ledger._evidence(got[0]),
                    "evidence_ids": [i["id"] for i in got], "added_by": "agent"})

    has = facts.__contains__
    if has("T1095"):
        say("mở reverse shell, nối tới máy điều khiển rồi gắn shell vào kết nối", ["T1095", "T1059.004"])
    if has("T1027"):
        text = "giấu mã Python bằng mã hoá (nhiều lớp), giải ra rồi exec" if len(ran) > 1 else \
            "giấu mã Python bằng mã hoá, giải ra rồi exec" if ran else "giấu lệnh hoặc địa chỉ bằng cách mã hoá, ghép chuỗi"
        say(text + (", có kiểm tra trình gỡ lỗi" if has("T1622") else ""), ["T1027", "T1622"])
    tools = [t for t in _WITH if has(t) and not (t == "T1059.004" and has("T1095"))]
    if has("T1105") and not has("T1496"):
        h = host(facts["T1105"]["file"])
        by = [_WITH[t] for t in tools if facts[t]["file"] == facts["T1105"]["file"]]
        say(f"tải file hoặc mã từ {h or 'mạng'} về rồi ghi ra đĩa hoặc chạy" + (f", dùng {_join(by)}" if by else ""), ["T1105", *tools])
    got = [t for t in _COLLECT if has(t)]
    send = [t for t in _SEND if has(t)]
    if got and send:
        h = host(facts[send[0]]["file"])
        say(f"thu thập {_join([_COLLECT[t] for t in got])} rồi gửi ra ngoài {_join([channel(t) for t in send])}" + (f" ({h})" if h else ""),
            [*send, *got])
    elif read := [t for t in _ALONE if has(t)]:
        say(f"đọc {_join([_COLLECT[t] for t in read])}", read)
    if persist := [t for t in _PERSIST if has(t)]:
        say(f"cài cơ chế tự chạy lại bằng {_join([_PERSIST[t] for t in persist])}", persist)
    if has("T1102"):
        shell = has("T1059.004") and facts["T1059.004"]["file"] == facts["T1102"]["file"]
        say("nhận lệnh điều khiển từ xa qua dịch vụ web (Discord, Telegram)" + (" rồi chạy bằng shell" if shell else ""), ["T1102", "T1059.004"])
    for tid, text in _SINGLE.items():
        if has(tid):
            say(text, [tid])
    hook = facts.get("T1059.006")
    if out and hook and "lớp cài đặt tuỳ biến" in hook["label"] and all(b["evidence"]["file"] != hook["file"] for b in out):
        b = out[0]      # mã độc nằm ở file khác, lớp cài đặt trong setup.py là chỗ kích hoạt
        b["description"] = "Lớp cài đặt trong setup.py tự chạy mã khi cài gói. " + b["description"]
        b["evidence_ids"].append(hook["id"])
    if not out and alone:
        if tools:
            say(f"chạy lệnh bằng {_join([_WITH[t] for t in tools])}", tools)
        elif has("T1059.006"):
            say("tự chạy mã Python của gói", ["T1059.006"])
    return out


def compose(report: dict, ledger: Ledger) -> dict:
    """Báo cáo đã qua `finalize` -> báo cáo có danh sách hành vi cuối cùng."""
    said = [b for b in report.get("behaviors") or [] if isinstance(b, dict)]
    if report["verdict"]["label"] == "benign":
        notes = [f"mô hình ghi nhận (gói kết luận sạch): {str(b.get('description') or '')[:150]}" for b in said]
        return {**report, "behaviors": [], "unknowns": report["unknowns"] + notes}
    made = from_facts(ledger) or from_facts(ledger, alone=not said)
    # Câu chép nguyên thông báo của rule ("Detects the use of...") chỉ giữ khi không dựng được câu nào rõ hơn.
    raw = {str(t) for i in ledger.items for t in (i.get("message"), i["label"]) if t} if made else set()
    seen: set[str] = set()
    kept = []
    for b in said:
        d = str(b.get("description") or "").strip()
        if d in raw or d.lower() in seen:
            continue
        seen.add(d.lower())
        kept.append(b)
    return {**report, "behaviors": made + kept}
