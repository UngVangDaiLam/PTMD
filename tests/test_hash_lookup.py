"""Test bổ sung cho `hash_lookup` bằng HTTP giả (không gọi mạng thật).

Kiểm tra: các mã lỗi của VT/MalwareBazaar/OSV, cái gì được cache và cái gì không,
TTL cache, rate limit, tra hash file, CLI kiểm tra thủ công, và ràng buộc "VT chỉ tra hash".
"""

from __future__ import annotations

import inspect
import json
import time
from pathlib import Path

import pytest
import requests

from tools import hash_lookup
from tools.hash_lookup import Cache, RateLimiter

SHA = "c" * 64


class Resp:
    def __init__(self, status: int, body: object = None) -> None:
        self.status_code, self._b = status, body if body is not None else {}

    def json(self):
        if isinstance(self._b, Exception):
            raise self._b
        return self._b


class FakeHTTP:
    """Trả phản hồi theo dịch vụ; ghi lại mọi lời gọi."""

    def __init__(self, vt=None, mb=None, osv=None, otx=None, pypi=None) -> None:
        self.routes = {"virustotal": vt, "abuse.ch": mb, "osv.dev": osv, "alienvault": otx, "pypi.org": pypi}
        self.calls: list[tuple[str, str, dict]] = []

    def __call__(self, method, url, **kw):
        self.calls.append((method, url, kw))
        for k, v in self.routes.items():
            if k in url:
                if isinstance(v, Exception):
                    raise v
                return v if v is not None else Resp(500)
        raise AssertionError(f"URL lạ: {url}")

    def count(self, service: str) -> int:
        return sum(service in c[1] for c in self.calls)


@pytest.fixture
def keys(monkeypatch):
    monkeypatch.setenv("VT_API_KEY", "k-vt")
    monkeypatch.setenv("MALWAREBAZAAR_API_KEY", "k-mb")
    monkeypatch.delenv("OTX_API_KEY", raising=False)


def args(tmp_path: Path, **kw) -> dict:
    empty = tmp_path / "pkg"
    empty.mkdir(exist_ok=True)
    a = {"path": str(empty), "_package_sha256": SHA, "_cache_dir": str(tmp_path / "cache"),
         "name": "demo-pkg", "version": "1.0", "_sleep": lambda s: None}
    a.update(kw)
    return a


def install(monkeypatch, fake: FakeHTTP) -> FakeHTTP:
    monkeypatch.setattr(hash_lookup, "_http", fake)
    return fake


# ---------------- VirusTotal ----------------

def test_vt_404_is_not_clean_and_is_cached(tmp_path, keys, monkeypatch):
    f = install(monkeypatch, FakeHTTP(vt=Resp(404), mb=Resp(200, {"query_status": "hash_not_found"}),
                                      osv=Resp(200, {})))
    out = hash_lookup.run(args(tmp_path))
    vt = out["lookups"]["package"]["virustotal"]
    assert vt["found"] is False and "không có nghĩa là sạch" in vt["note"]
    hash_lookup.run(args(tmp_path))
    assert f.count("virustotal") == 1   # 404 là kết quả hợp lệ, được cache


@pytest.mark.parametrize("status,needle", [(429, "429"), (401, "API key"), (403, "API key"), (500, "HTTP 500")])
def test_vt_errors_not_cached(tmp_path, keys, monkeypatch, status, needle):
    f = install(monkeypatch, FakeHTTP(vt=Resp(status), mb=Resp(200, {"query_status": "hash_not_found"}),
                                      osv=Resp(200, {})))
    out = hash_lookup.run(args(tmp_path))
    assert needle in out["lookups"]["package"]["virustotal"]["error"]
    hash_lookup.run(args(tmp_path))
    assert f.count("virustotal") == 2   # lỗi không được cache, lần sau tra lại


def test_network_error_becomes_error_field(tmp_path, keys, monkeypatch):
    install(monkeypatch, FakeHTTP(vt=requests.ConnectionError("x"), mb=requests.Timeout("y"),
                                  osv=Resp(200, requests.exceptions.JSONDecodeError("bad", "", 0))))
    out = hash_lookup.run(args(tmp_path))
    assert out["lookups"]["package"]["virustotal"]["error"].startswith("lỗi mạng")
    assert out["lookups"]["package"]["malwarebazaar"]["error"].startswith("lỗi mạng")
    assert out["osv"]["error"].startswith("lỗi mạng")
    assert not (tmp_path / "cache" / "vt").exists()


def test_vt_only_sends_hash_never_files():
    """Ràng buộc mục 2.4: không có đường upload file tới VT."""
    src = inspect.getsource(hash_lookup)
    assert '"GET", VT_URL' in src
    assert "files=" not in src and "upload" not in inspect.getsource(hash_lookup.vt_lookup)
    assert "error" in hash_lookup.vt_lookup("C" * 63, "k", None)   # không phải SHA-256 -> từ chối trước khi gọi


def test_include_files_queries_file_hashes(tmp_path, keys, monkeypatch):
    f = install(monkeypatch, FakeHTTP(vt=Resp(404), mb=Resp(200, {"query_status": "hash_not_found"}),
                                      osv=Resp(200, {})))
    a = args(tmp_path, include_files="true")
    pkg = Path(a["path"])
    (pkg / "setup.py").write_text("from setuptools import setup\nsetup(name='demo-pkg')\n")
    (pkg / "demo").mkdir()
    (pkg / "demo" / "__init__.py").write_text("x = 1\n")
    out = hash_lookup.run(a)
    assert set(out["lookups"]) == {"package", *[x["file"] for x in out["files"][:3]]}
    file_hashes = {x["sha256"] for x in out["files"][:3]}
    queried = {c[1].rsplit("/", 1)[-1] for c in f.calls if "virustotal" in c[1]}
    assert queried == {SHA} | file_hashes


def test_no_package_sha_means_only_osv(tmp_path, keys, monkeypatch):
    f = install(monkeypatch, FakeHTTP(osv=Resp(200, {})))
    out = hash_lookup.run(args(tmp_path, _package_sha256=""))
    assert out["lookups"] == {} and out["package_sha256"] is None
    assert f.count("virustotal") == 0 and f.count("abuse.ch") == 0 and f.count("osv.dev") == 1


# ---------------- MalwareBazaar ----------------

def test_mb_found_and_bad_key(tmp_path, keys, monkeypatch):
    body = {"query_status": "ok", "data": [{"signature": "PyStealer", "tags": ["pypi", "stealer"],
                                            "file_type": "zip", "first_seen": "2024-03-01 10:00:00",
                                            "file_name": "evil-1.0.tar.gz"}]}
    f = install(monkeypatch, FakeHTTP(vt=Resp(404), mb=Resp(200, body), osv=Resp(200, {})))
    mb = hash_lookup.run(args(tmp_path))["lookups"]["package"]["malwarebazaar"]
    assert mb["found"] and mb["signature"] == "PyStealer" and mb["tags"] == ["pypi", "stealer"]
    mb_call = next(c for c in f.calls if "abuse.ch" in c[1])
    assert mb_call[0] == "POST" and mb_call[2]["data"] == {"query": "get_info", "hash": SHA}
    assert mb_call[2]["headers"] == {"Auth-Key": "k-mb"}

    f.routes["abuse.ch"] = Resp(200, {"query_status": "unknown_auth_key"})
    out = hash_lookup.run(args(tmp_path, _cache_dir=str(tmp_path / "c2")))
    assert "Auth-Key" in out["lookups"]["package"]["malwarebazaar"]["error"]


# ---------------- OSV ----------------

def test_osv_mal_in_aliases_and_counts(tmp_path, keys, monkeypatch):
    vulns = [{"id": "GHSA-xxxx-yyyy-zzzz", "summary": "Malware in demo-pkg", "aliases": ["MAL-2024-42"]},
             {"id": "PYSEC-2023-1", "summary": "bug thường"},
             {"id": "MAL-2024-42", "summary": "Malicious code in demo-pkg (PyPI)"}]
    f = install(monkeypatch, FakeHTTP(vt=Resp(404), mb=Resp(200, {"query_status": "hash_not_found"}),
                                      osv=Resp(200, {"vulns": vulns})))
    osv = hash_lookup.run(args(tmp_path))["osv"]
    assert osv["known_malicious"] and osv["malicious_ids"] == ["MAL-2024-42"] and osv["count"] == 3
    assert osv["query"] == "demo-pkg==1.0"
    body = next(c for c in f.calls if "osv.dev" in c[1])[2]["json"]
    assert body == {"package": {"name": "demo-pkg", "ecosystem": "PyPI"}, "version": "1.0"}


def test_osv_no_vulns_and_version_optional(tmp_path, monkeypatch):
    monkeypatch.delenv("VT_API_KEY", raising=False)
    monkeypatch.delenv("MALWAREBAZAAR_API_KEY", raising=False)
    f = install(monkeypatch, FakeHTTP(osv=Resp(200, {})))
    out = hash_lookup.run(args(tmp_path, version=None))
    assert out["osv"]["found"] is False and out["osv"]["known_malicious"] is False
    assert out["osv"]["query"] == "demo-pkg==*"
    assert "version" not in f.calls[0][2]["json"]
    assert out["lookups"]["package"]["virustotal"] == {"skipped": "chưa đặt VT_API_KEY"}


def test_osv_name_from_metadata(tmp_path, monkeypatch):
    f = install(monkeypatch, FakeHTTP(osv=Resp(200, {})))
    a = args(tmp_path, name=None, version=None, _package_sha256="")
    Path(a["path"], "PKG-INFO").write_text("Metadata-Version: 2.1\nName: from-meta\nVersion: 2.3\n")
    out = hash_lookup.run(a)
    assert out["osv"]["query"] == "from-meta==2.3"
    assert f.calls[0][2]["json"]["package"]["name"] == "from-meta"


# ---------------- cache + rate limit ----------------

def test_cache_ttl_and_corrupt_file(tmp_path):
    c = Cache(tmp_path, ttl_days=1)
    c.put("vt", SHA, {"found": False})
    assert c.get("vt", SHA) == {"found": False, "cached": True}
    p = tmp_path / "vt" / f"{SHA}.json"
    rec = json.loads(p.read_text())
    rec["_ts"] = time.time() - 2 * 86400
    p.write_text(json.dumps(rec))
    assert c.get("vt", SHA) is None            # hết hạn
    p.write_text("{không phải json", encoding="utf-8")
    assert c.get("vt", SHA) is None            # hỏng
    p.write_text(json.dumps({"_ts": time.time()}))
    assert c.get("vt", SHA) is None            # thiếu data
    assert c.get("vt", "chưa có") is None


def test_rate_limiter_state_shared_between_runs(tmp_path):
    t = [0.0]
    slept: list[float] = []

    def sleep(s):
        slept.append(s)
        t[0] += s

    state = tmp_path / "rate.json"
    for i in range(4):   # 4 "lần chạy" khác nhau, mỗi lần 1 request, cách nhau 10 giây
        assert RateLimiter(state, 4, sleep=sleep, clock=lambda: t[0]).acquire()
        t[0] += 10
    assert slept == []
    assert RateLimiter(state, 4, sleep=sleep, clock=lambda: t[0]).acquire()
    assert slept == [pytest.approx(20.5)]   # request đầu ở t=0, giờ t=40 -> chờ tới t=60.5


def test_rate_limiter_after_lowering_limit(tmp_path):
    """State có 4 dấu thời gian nhưng giới hạn mới là 2: phải chờ dấu thứ 3 từ cuối hết hạn."""
    state = tmp_path / "rate.json"
    state.write_text(json.dumps([0.0, 10.0, 20.0, 30.0]))
    t = [35.0]
    slept: list[float] = []

    def sleep(s):
        slept.append(s)
        t[0] += s

    assert RateLimiter(state, 2, sleep=sleep, clock=lambda: t[0]).acquire()
    assert slept == [pytest.approx(60 - (35 - 20) + 0.5)]
    now = t[0]
    assert len([x for x in json.loads(state.read_text()) if now - x < 60]) <= 2


def test_registry_config_reaches_tool(tmp_path):
    from tools.registry import tool_config_from
    tc = tool_config_from({"tools": {"hash_lookup": {"offline": True, "virustotal_rpm": 2,
                                                       "cache_dir": str(tmp_path / "hc"), "cache_ttl_days": 3}}})
    assert tc["hash_lookup"] == {"_cache_dir": str(tmp_path / "hc"), "_vt_rpm": 2, "_ttl_days": 3,
                                 "_offline": True, "_osv": True, "_pypi": True}


# ---------------- CLI ----------------

def test_cli_check(tmp_path, keys, monkeypatch, capsys):
    f = install(monkeypatch, FakeHTTP(vt=Resp(404), mb=Resp(200, {"query_status": "hash_not_found"}),
                                      osv=Resp(200, {"vulns": [{"id": "MAL-2022-1"}]})))
    monkeypatch.setattr("dotenv.load_dotenv", lambda *a, **k: None, raising=False)
    assert hash_lookup.main(["--sha256", SHA.upper(), "--name", "colourama", "--no-cache"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["package_sha256"] == SHA and out["osv"]["known_malicious"] and "files" not in out
    assert f.count("virustotal") == 1 and f.count("abuse.ch") == 1
    assert hash_lookup.main(["--sha256", "abc"]) == 2


# ---------------- AlienVault OTX ----------------

OTX_BODY = {"pulse_info": {"count": 3, "pulses": [
    {"name": "PyPI stealer wave", "malware_families": [{"display_name": "W4SP"}],
     "attack_ids": [{"id": "T1195.002"}, {"id": "T1552.001"}]},
    {"name": "x" * 300, "malware_families": [{"display_name": "W4SP"}, {"display_name": "Generic"}],
     "attack_ids": [{"id": "T1195.002"}]},
    {"name": "third", "malware_families": [], "attack_ids": []}]}}


def test_otx_found_summarised(tmp_path, keys, monkeypatch):
    monkeypatch.setenv("OTX_API_KEY", "k-otx")
    f = install(monkeypatch, FakeHTTP(vt=Resp(404), mb=Resp(200, {"query_status": "hash_not_found"}),
                                      osv=Resp(200, {}), otx=Resp(200, OTX_BODY), pypi=Resp(404)))
    otx = hash_lookup.run(args(tmp_path))["lookups"]["package"]["otx"]
    assert otx["found"] and otx["pulse_count"] == 3
    assert otx["families"][0] == "W4SP" and otx["attack_ids"][0] == "T1195.002"
    assert max(len(n) for n in otx["pulse_names"]) <= 100
    otx_calls = [c for c in f.calls if "alienvault" in c[1]]
    assert otx_calls[0][1].endswith(f"/file/{SHA}/general")
    assert otx_calls[0][2]["headers"]["X-OTX-API-KEY"] == "k-otx"
    assert "data" not in otx_calls[0][2] and "files" not in otx_calls[0][2]   # chỉ gửi hash
    hash_lookup.run(args(tmp_path))
    assert f.count("alienvault") == 1                                       # lần 2 lấy cache


@pytest.mark.parametrize("resp,key,needle", [
    (Resp(200, {"pulse_info": {"count": 0, "pulses": []}}), "found", False),
    (Resp(403), "error", "OTX_API_KEY"),
    (Resp(502), "error", "OTX HTTP 502"),
])
def test_otx_empty_and_errors(tmp_path, keys, monkeypatch, resp, key, needle):
    monkeypatch.setenv("OTX_API_KEY", "k-otx")
    install(monkeypatch, FakeHTTP(vt=Resp(404), mb=Resp(200, {"query_status": "hash_not_found"}),
                                  osv=Resp(200, {}), otx=resp, pypi=Resp(404)))
    otx = hash_lookup.run(args(tmp_path))["lookups"]["package"]["otx"]
    assert otx[key] is needle if isinstance(needle, bool) else needle in otx[key]


def test_otx_skipped_without_key(tmp_path, keys, monkeypatch):
    f = install(monkeypatch, FakeHTTP(vt=Resp(404), mb=Resp(200, {"query_status": "hash_not_found"}),
                                      osv=Resp(200, {}), pypi=Resp(404)))
    out = hash_lookup.run(args(tmp_path))
    assert "OTX_API_KEY" in out["lookups"]["package"]["otx"]["skipped"] and f.count("alienvault") == 0


# ---------------- PyPI ----------------

def test_pypi_removed_package(tmp_path, monkeypatch):
    f = install(monkeypatch, FakeHTTP(osv=Resp(200, {}), pypi=Resp(404)))
    out = hash_lookup.run(args(tmp_path, _package_sha256="", version=None))
    assert out["pypi"]["on_pypi"] is False and "bị gỡ" in out["pypi"]["note"]
    assert [c[1] for c in f.calls if "pypi.org" in c[1]] == ["https://pypi.org/pypi/demo-pkg/json"]


def test_pypi_present_with_version(tmp_path, monkeypatch):
    body = {"info": {"version": "1.0", "yanked": False}, "releases": {
        "0.9": [{"upload_time_iso_8601": "2020-01-02T00:00:00Z"}], "1.0": [{"upload_time": "2021-05-06T00:00:00"}]}}
    f = install(monkeypatch, FakeHTTP(osv=Resp(200, {}), pypi=Resp(200, body)))
    out = hash_lookup.run(args(tmp_path, _package_sha256=""))
    assert out["pypi"]["on_pypi"] and out["pypi"]["release_count"] == 2
    assert out["pypi"]["first_upload"] == "2020-01-02" and out["pypi"]["query"] == "demo-pkg==1.0"
    assert any(c[1] == "https://pypi.org/pypi/demo-pkg/1.0/json" for c in f.calls)


def test_pypi_rejects_bad_name(tmp_path, monkeypatch):
    f = install(monkeypatch, FakeHTTP(osv=Resp(200, {}), pypi=Resp(404)))
    out = hash_lookup.run(args(tmp_path, _package_sha256="", name="../../evil", version=None))
    assert "không hợp lệ" in out["pypi"]["error"] and f.count("pypi.org") == 0
