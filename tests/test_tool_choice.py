"""Test eval/tool_choice.py: chấm từng lần mô hình chọn tool từ nhật ký."""

import json
from pathlib import Path

import pytest

from agent import prompts
from agent.evidence import Ledger
from eval.tool_choice import State, choices, collect, gain_interval, judge, main, same_path, to_markdown

SECRET = "aHR0cHM6Ly9jb2xsZWN0LmV4YW1wbGUudGVzdC91cA=="


def first(level="high", ev="E1 [giải mã chuỗi ẩn] demo/__init__.py:5 | U = b64decode('" + SECRET + "')", pkg="demo"):
    return {"step": 0, "thought": "triage tự động (không dùng LLM)", "action": "read_metadata", "action_input": {"path": "."},
            "observation_summary": f'"package": "{pkg}"\n"level": "{level}"\n{ev}', "tokens": 0}


def pick(step, tool, obs="", args=None, thought="E1", tokens=100):
    return {"step": step, "thought": thought, "action": tool, "action_input": args or {"path": "."},
            "observation_summary": obs, "tokens": tokens}


def one(*recs, **kw):
    got = choices([first(**kw), *recs])
    assert got is not None
    return got


def test_evidence_lines_match_what_ledger_writes():
    """Khoá theo định dạng thật của Ledger: đổi cách viết bằng chứng mà quên sửa ở đây thì test này hỏng."""
    lg = Ledger()
    lg._add("semgrep_scan", "rule", "cmp198-x ERROR", "a dir/m.py", 7, "code | x", message="mô tả")
    lg._add("hash_lookup", "known", "OSV MAL-1", text="độc")
    st = State('"level": "high"\n' + lg.render(lg.items))
    assert st.evidence == {"E1": {"label": "cmp198-x ERROR", "file": "a dir/m.py"}, "E2": {"label": "OSV MAL-1", "file": ""}}


@pytest.mark.parametrize("tool,args,ok", [
    ("semgrep_scan", {"path": "."}, True),
    ("read_file", {"path": "./demo/__init__.py"}, True),
    ("read_file", {"path": "setup.py"}, True),
    ("read_file", {"path": "demo/other.py"}, False),
    ("decode_string", {"data": SECRET}, True),
    ("decode_string", {"data": "Ym9ndXMgc3RyaW5n"}, False),       # chuỗi không có trong những gì đã thấy
    ("hash_lookup", {}, False),                                   # mã có dấu hiệu mà chưa quét
    ("fuzzy_similarity", {}, False),
    ("read_metadata", {}, False),
])
def test_judge_first_choice(tool, args, ok):
    assert one(pick(1, tool, args=args))[0]["ok"] is ok


def test_low_level_wants_lookup():
    got = one(pick(1, "hash_lookup"), level="low", ev="")
    assert got[0]["ok"] and got[0]["chance"] == pytest.approx(2 / 3)   # low còn mở read_file
    assert not one(pick(1, "semgrep_scan"), level="low", ev="")[0]["ok"]


def test_later_evidence_does_not_justify_earlier_choice():
    got = one(pick(1, "fuzzy_similarity"), pick(2, "semgrep_scan", "E2 [cmp198-x ERROR] a.py:1 | m"),
              pick(3, "fuzzy_similarity", args={"path": "a"}))
    assert [g["ok"] for g in got] == [False, True, False]        # lần 3: tool đã chạy ở bước 1
    got = one(pick(1, "semgrep_scan", "E2 [cmp198-x ERROR] a.py:1 | m"), pick(2, "fuzzy_similarity"))
    assert got[1]["ok"]


def test_repeat_and_scanner_reuse_are_bad():
    got = one(pick(1, "semgrep_scan", "Không có rule nào kích hoạt."), pick(2, "semgrep_scan", '"note": "đã gọi"'),
              pick(3, "hash_lookup"))
    assert [g["ok"] for g in got] == [True, False, True]


def test_failed_tool_may_be_tried_again_elsewhere():
    """Semgrep lỗi thì chưa tính là đã quét, nên hash_lookup vẫn là chọn vội."""
    assert not one(pick(1, "semgrep_scan", '"error": "x"'), pick(2, "hash_lookup"))[1]["ok"]


def test_code_steps_and_final_are_not_choices():
    assert one(pick(1, "semgrep_scan", tokens=0), pick(2, "final_answer"), pick(3, "parse_error")) == []


def test_code_record_logged_first_does_not_leak():
    """Bản ghi kiểm chứng của code đứng trước lời gọi cùng bước: chưa được tính là mô hình đã thấy."""
    shown = pick(1, "read_file", "E9 demo/x.py dòng 1-3, xem vì E1 [a]", tokens=0)
    got = one(shown, pick(1, "semgrep_scan", thought="E9"), pick(2, "read_file", args={"path": "demo/x.py"}, thought="E9"))
    assert (got[0]["cite"], got[1]["cite"], got[1]["ok"]) == ("không tồn tại", "có thật", True)


def test_verify_step_limits_choices():
    more = prompts.verify_notice("đủ", True)
    got = one(pick(1, "semgrep_scan", "E2 [cmp198-x ERROR] a.py:1 | m" + more), pick(2, "guarddog_scan_skipped"))
    assert not got[1]["ok"] and got[1]["chance"] == 1.0           # chỉ còn read_file, decode_string, đều hợp lý
    stop = prompts.verify_notice("đủ", False)
    got = one(pick(1, "semgrep_scan", stop), pick(2, "read_file_skipped", args={"path": "setup.py"}))
    assert not got[1]["ok"] and got[1]["chance"] == 0.0


def test_escalation_opens_tools():
    got = one(pick(1, "guarddog_scan", "E2 [threat-x] a.py:1 | m\n[triage] Dấu hiệu mạnh hơn: nâng mức lên high, mở"),
              pick(2, "fuzzy_similarity"), level="medium")
    assert got[1]["level"] == "high" and got[1]["ok"]


def test_paths_and_hashes_are_not_encoded_strings():
    st = State('"level": "high"\nE1 [kết nối mạng] src/package/subpackage/module2/file.py:1 | ' + "ab12" * 16)
    assert not st.encoded and judge("decode_string", st)[0] is False


def test_sequential_flow_is_reported_not_scored():
    assert choices([pick(1, "read_metadata")]) is None
    assert choices([]) is None


def test_interval_needs_enough_packages():
    rows = [{"sample": f"s{i}", "ok": True, "chance": 0.5} for i in range(5)]
    assert gain_interval(rows[:4]) is None
    assert gain_interval(rows) == (0.5, 0.5)


def test_same_path():
    rows = [{"sample": s, "run": r, "tool": t} for s, r, t in
            [("a", 1, "x"), ("a", 2, "x"), ("b", 1, "x"), ("b", 2, "y"), ("c", 1, "x")]]
    assert same_path(rows) == (1, 2)


def test_reads_results_dir_moved_from_vm(tmp_path: Path):
    (tmp_path / "logs").mkdir()
    log = tmp_path / "logs" / "x.jsonl"
    log.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in (first(), pick(1, "semgrep_scan", thought="=1+1"))) + '\n{"step": 2, "th',
                   encoding="utf-8")
    base = {"run": 1, "set": "malicious", "ok": True, "report": {"stats": {"tools_unavailable": ["fuzzy_similarity"]}}}
    (tmp_path / "results.jsonl").write_text(
        json.dumps({**base, "sample": "x", "log_file": "/home/kali/PTMD/logs/x.jsonl"}) + "\n"
        + json.dumps({**base, "sample": "y", "log_file": "/home/kali/PTMD/logs/khong-co.jsonl"}) + "\n", encoding="utf-8")
    rows, info = collect([tmp_path])
    assert len(rows) == 1 and info["missing"] == 1
    assert main([str(tmp_path)]) == 0
    assert "không tìm thấy" in (tmp_path / "score" / "tool_choice.md").read_text(encoding="utf-8")
    assert "'=1+1" in (tmp_path / "score" / "tool_choice.csv").read_text(encoding="utf-8-sig")


def test_report_says_when_not_better_than_chance():
    rows = [{"sample": f"s{i}", "run": 1, "set": "", "tool": "read_file", "level": "high", "ok": i % 2 == 0, "why": "w",
             "chance": 0.5, "encoded": False, "decode_open": True, "cite": "có thật"} for i in range(10)]
    info = {"logs": 10, "missing": 0, "not_triage": 0, "no_choice": 0}
    assert "Chưa kết luận được" in to_markdown(rows, info)
    assert "Không có lần chọn nào" in to_markdown([], info)
