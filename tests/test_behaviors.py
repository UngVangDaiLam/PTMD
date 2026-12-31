"""Viết lại hành vi từ kỹ thuật tĩnh (agent/behaviors.py) và lọc IOC yếu (agent/evidence.py). Mẫu trong test là giả."""

from agent.behaviors import compose
from agent.evidence import STATIC, Ledger, drop_prefixes, is_public_service, is_weak_ioc


def _ledger(tech, iocs=(), layers=()):
    led = Ledger()
    led.add_output(STATIC, {"signals": [], "techniques": [{"id": t, "why": w, "file": f, "line": 3, "code": "x"} for t, w, f in tech],
                            "iocs": [{"type": t, "value": v, "file": f, "line": 5} for t, v, f in iocs],
                            "layers": [{"file": f, "line": 1, "ran": True, "preview": "p"} for f in layers]})
    return led


def _rep(label="malicious", said=()):
    return {"verdict": {"label": label}, "behaviors": [{"description": d, "evidence": {"tool": "read_file", "file": "a.py"}} for d in said],
            "unknowns": []}


def _text(r):
    return [b["description"] for b in r["behaviors"]]


def test_collect_and_send_become_one_sentence():
    led = _ledger([("T1082", "", "a/main.py"), ("T1552.001", "", "a/main.py"), ("T1567", "", "a/main.py")],
                  [("webhook", "https://discord.com/api/webhooks/1/abc", "a/main.py")])
    r = compose(_rep(said=["Gửi dữ liệu"]), led)
    assert len(r["behaviors"]) == 2 and _text(r)[1] == "Gửi dữ liệu"
    b = r["behaviors"][0]
    assert "hostname" in b["description"] and "biến môi trường" in b["description"] and "webhook Discord" in b["description"]
    assert b["added_by"] == "agent" and b["evidence"]["file"] == "a/main.py" and b["evidence"]["tool"] == STATIC
    assert len(b["evidence_ids"]) == 3


def test_host_is_named_only_when_it_is_certain():
    tech = [("T1105", "", "setup.py"), ("T1059.001", "", "setup.py")]
    one = _text(compose(_rep(), _ledger(tech, [("url", "http://1.2.3.4/x.exe", "setup.py")])))[0]
    assert "từ 1.2.3.4 về" in one and "PowerShell" in one and one.startswith("Khi cài gói")
    two = _text(compose(_rep(), _ledger(tech, [("url", "http://1.2.3.4/x.exe", "setup.py"), ("url", "http://5.6.7.8/y", "setup.py")])))[0]
    assert "từ mạng về" in two and "1.2.3.4" not in two


def test_benign_report_has_no_behaviors_but_keeps_what_the_model_saw():
    r = compose(_rep("benign", ["Đọc README"]), _ledger([("T1082", "", "setup.py")]))
    assert r["behaviors"] == [] and any("Đọc README" in u for u in r["unknowns"])


def test_reading_host_info_alone_is_not_a_behavior():
    r = compose(_rep(said=["Chạy lệnh lạ"]), _ledger([("T1082", "", "a.py"), ("T1552.001", "", "a.py")]))
    assert _text(r) == ["Chạy lệnh lạ"]


def test_general_sign_only_when_the_model_said_nothing():
    tech = [("T1059.004", "", "a/__init__.py")]
    assert _text(compose(_rep(), _ledger(tech))) == ["Trong __init__.py: chạy lệnh bằng shell"]
    assert _text(compose(_rep(said=["Tải và chạy file"]), _ledger(tech))) == ["Tải và chạy file"]


def test_install_hook_is_mentioned_when_the_payload_is_elsewhere():
    led = _ledger([("T1059.006", "lớp cài đặt tuỳ biến chạy mã Python khi cài", "setup.py"), ("T1102", "", "a/main.py"),
                   ("T1059.004", "", "a/main.py")])
    t = _text(compose(_rep(), led))
    assert len(t) == 1 and t[0].startswith("Lớp cài đặt trong setup.py") and "rồi chạy bằng shell" in t[0]


def test_rule_message_and_repeated_sentences_are_dropped():
    led = _ledger([("T1095", "", "setup.py")])
    led.add_output("guarddog_scan", {"triggered_rules": [{"rule": "threat-x", "findings": [{"file": "setup.py", "line": 3, "message": "Detects x"}]}]})
    r = compose(_rep(said=["Detects x", "Mở shell", "mở shell"]), led)
    assert len(r["behaviors"]) == 2 and _text(r)[1] == "Mở shell"
    assert _text(compose(_rep(said=["Detects x"]), Ledger())) == ["Detects x"]


def test_hidden_layers_and_persistence():
    led = _ledger([("T1027", "", "a.pth"), ("T1622", "", "a.pth"), ("T1547.001", "", "a.pth"), ("T1053.005", "", "a.pth")], layers=["a.pth", "b.py"])
    t = _text(compose(_rep(), led))
    assert "nhiều lớp" in t[0] and "gỡ lỗi" in t[0] and "file .pth" in t[0] and "Startup" in t[1] and "Task Scheduler" in t[1]


def test_weak_iocs():
    for t, v in [("path", "/tmp/install.log"), ("path", ".electrum"), ("ip", "1.5.9.3"), ("url", "https://docs.example-lib.dev/a.html"),
                 ("url", "https://rocket.chat/docs/api"), ("domain", "bootstrap.pypa.io")]:
        assert is_weak_ioc(t, v), v
    for t, v in [("path", ".bash_history"), ("path", "/tmp/.kh"), ("ip", "8.217.1.5"), ("ip", "81.68.90.93"),
                 ("url", "https://docs.google.com/forms/d/x"), ("url", "http://a.top/log"), ("url", "http://a.top/docs/x.exe"),
                 ("webhook", "https://docs.a.top/api/webhooks/1/x")]:
        assert not is_weak_ioc(t, v), v
    assert is_public_service("url", "https://ipecho.net/plain")


def test_prefix_urls_and_repeated_tokens():
    tok = "123456789:" + "A" * 35
    rows = [{"type": t, "value": v} for t, v in [("url", "http://9.8.7.6:80"), ("url", "http://9.8.7.6:80/x.exe"), ("url", "http://9.8.7.6:8080"),
                                                 ("webhook", f"https://api.telegram.org/bot{tok}/sendMessage"), ("token", tok), ("token", "4" * 40)]]
    assert [r["value"] for r in drop_prefixes(rows)] == ["http://9.8.7.6:80/x.exe", "http://9.8.7.6:8080",
                                                         f"https://api.telegram.org/bot{tok}/sendMessage", "4" * 40]
