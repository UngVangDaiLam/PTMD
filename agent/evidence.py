"""Sổ bằng chứng của agent (khi bật triage): đánh số E1, E2... cho từng phát hiện của tool.

Mục đích (góp ý giữa kỳ): giảm token và không cho mô hình bịa.
- Tool đưa bằng chứng: mỗi phát hiện thành một dòng ngắn có mã E, vị trí file:dòng và mã thật.
- Mô hình chỉ trả verdict, loại hành vi và mô tả ngắn kèm mã E; không chép lại file, dòng, IOC, ATT&CK.
- `Ledger.expand` đổi báo cáo ngắn đó thành báo cáo đủ schema (CLAUDE.md mục 5). Mã E không có trong sổ,
  hoặc IOC không có trong output tool nào, thì không có bằng chứng và bị `finalize` loại.

Giới hạn: code kiểm được "bằng chứng có thật", chưa kiểm được mô tả bằng lời có diễn giải đúng đoạn mã không.

AN TOÀN: chỉ đọc file dạng text để lấy dòng mã, không chạy gì. Nội dung lấy từ mẫu là dữ liệu không tin cậy,
nơi gọi phải bọc trong <data>.
"""

from __future__ import annotations

import json
import re
from pathlib import Path, PurePosixPath
from urllib.parse import urlparse

from agent.triage import STRONG_GUARDDOG, _osv_malicious
from agent.verify import as_bool
from tools.common import SHARED_HOSTS, is_payload_url
from tools.static_facts import live_code

MAX_TEXT = 150                  # độ dài đoạn mã / mô tả trong một dòng bằng chứng
MAX_PER_TOOL = 10
MAX_SIGNALS = 8
MAX_IOCS = 10
MAX_REPORT_IOCS = 30             # số IOC tối đa trong báo cáo (static_facts gỡ mã giấu ra nhiều địa chỉ hơn các tool khác)
MAX_FILE = 5_000_000      # bằng agent/triage.py: tín hiệu ở file lớn vẫn phải có dòng mã kèm theo
MAX_READ_CHARS = 1600
VT_STRONG = 3                   # từ chừng này engine VT báo độc mới coi là bằng chứng mạnh
STATIC = "static_facts"
BEHAVIOR_TYPES = ("stealer", "downloader_dropper", "reverse_shell", "cryptominer",
                  "dependency_confusion_beacon", "other")
_ID_RE = re.compile(r"\bE\d+\b")
_IP_RE = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}")
_TEMPLATE_RE = re.compile(r"[{}]")           # "https://api.telegram.org/bot{0": chỗ điền biến, chưa phải địa chỉ
_CJK_RE = re.compile(r"[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uac00-\ud7af]")


def _one(v: object, n: int = MAX_TEXT) -> str:
    s = " ".join(str(v or "").split())
    return s if len(s) <= n else s[:n] + "…"


def _rel(v: object) -> str:
    return str(v or "").replace("\\", "/").strip().removeprefix("./").strip("/")


def _int(v: object) -> int:
    try:
        return int(v or 0)      # type: ignore[call-overload]
    except (TypeError, ValueError):
        return 0


def _host(v: str) -> str:
    try:
        return (urlparse(v if "://" in v else "//" + v).hostname or "").lower()
    except ValueError:
        return ""


# Dịch vụ công khai mà cả gói sạch lẫn mã độc đều dùng: tự nó không phải địa chỉ của kẻ tấn công nên không đưa vào IOC.
_PUBLIC_HOSTS = ("ipify.org", "ip-api.com", "ipinfo.io", "ifconfig.me", "icanhazip.com", "ipapi.co", "ident.me", "tnedi.me", "ipecho.net", "wtfismyip.com", "checkip.dyndns.org",
                 "geolocation-db.com", "checkip.amazonaws.com", "w3.org", "schemas.microsoft.com", "learn.microsoft.com",
                 "docs.microsoft.com", "stackoverflow.com", "wikipedia.org", "example.com", "example.org", "example.net",
                 "ipgeolocation.io", "gofile.io", "ip.me", "python.org", "windows.net", "metadata.google.internal", "curl.se", "freedesktop.org", "apple.com", "httpbin.org",
                 "readthedocs.io", "ethereum.org", "mozilla.org", "ietf.org", "json-schema.org",
                 "invalid", "example", "test", "localhost")
# Trang lớn hay bị mã đánh cắp nhắm tới: địa chỉ trần của chúng là mục tiêu, không phải nơi nhận dữ liệu. Chỉ bỏ khi
# đúng tên miền chính (drive.google.com, docs.google.com vẫn giữ vì có thể chứa file độc hoặc biểu mẫu nhận dữ liệu).
_PUBLIC_DNS = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "114.114.114.114"}
_TARGET_SITES = {"coinbase.com", "binance.com", "paypal.com", "roblox.com", "netflix.com", "instagram.com", "tiktok.com",
                 "twitter.com", "x.com", "facebook.com", "spotify.com", "amazon.com", "ebay.com", "steamcommunity.com",
                 "google.com", "youtube.com", "microsoft.com", "discord.gg", "baidu.com", "gmail.com", "yahoo.com", "outlook.com",
                 "steam.com", "epicgames.com", "telegram.com"}

_LOG_FILE = re.compile(r"\.log(?:\.\d+)?$", re.I)
_TARGET_APP = re.compile(r"\.(?:electrum|bitcoin|ethereum|litecoin|dogecoin|dash|monero|zcash|exodus|atomic)", re.I)
_PYTHON_SITES = ("pypa.io", "pypi.org", "python.org", "pythonhosted.org")


def is_weak_ioc(ioc_type: object, value: object) -> bool:
    """Giá trị không đủ để truy ra hay chặn được gì: file nhật ký, thư mục ví đứng trần (".electrum", là thứ bị nhắm tới), số phiên bản
    bốn phần bị đọc nhầm thành IP ("1.5.9.3"), trang tài liệu, hạ tầng của chính PyPI."""
    v = str(value or "").strip()
    if ioc_type == "path":
        return bool(_LOG_FILE.search(v) or _TARGET_APP.fullmatch(v))
    if ioc_type == "ip":
        return bool(_IP_RE.fullmatch(v)) and all(int(x) < 10 for x in v.split("."))
    if ioc_type not in ("url", "domain") or _is_channel(ioc_type, v) or is_payload_url(v):
        return False
    host = _host(v)
    if any(host == h or host.endswith("." + h) for h in _PYTHON_SITES):
        return True
    path = v.split("://", 1)[-1].partition("/")[2].lower()
    return (host.startswith("docs.") and host != "docs.google.com") or path == "docs" or path.startswith("docs/")


def drop_prefixes(rows: list[dict]) -> list[dict]:
    """Bỏ URL chỉ là phần đầu của một URL khác cùng máy chủ và cổng ("http://a:80" khi đã có "http://a:80/x.exe"), và token đã
    nằm trong URL bot ngay cạnh: cùng một dấu vết ghi hai lần."""
    urls = [str(r["value"]) for r in rows if r["type"] in ("url", "webhook")]

    def cut(v: str) -> bool:
        base = v.rstrip("/")
        return any(u != v and u.rstrip("/") != base and u.startswith((base + "/", base + "?")) for u in urls)
    kept = [r for r in rows if r["type"] not in ("url", "webhook") or not cut(str(r["value"]))]
    return [r for r in kept if r["type"] != "token" or not any(str(r["value"]) in u for u in urls)]


def is_public_service(ioc_type: object, value: object) -> bool:
    """Địa chỉ công khai, không chỉ ra kẻ tấn công. Webhook và link tải file không bao giờ bị bỏ."""
    v = str(value or "")
    if ioc_type == "ip":
        return v in _PUBLIC_DNS
    if _is_channel(ioc_type, v) or ioc_type not in ("url", "domain"):
        return False
    host = _host(v)
    if any(host == h or host.endswith("." + h) for h in _PUBLIC_HOSTS):
        return True
    if is_payload_url(v):
        return False
    if host.removeprefix("www.") in _TARGET_SITES:
        return True
    if host in ("discord.com", "discordapp.com", "canary.discord.com"):
        return "/api/webhooks/" not in v
    return host in ("cdn.discordapp.com", "media.discordapp.net") and "/attachments/" not in v


def _is_channel(ioc_type: object, value: object) -> bool:
    """Webhook/bot nhắn tin: kênh hay dùng để tuồn dữ liệu, khác với URL thường."""
    return ioc_type == "webhook" or any(k in str(value) for k in ("/api/webhooks/", "api.telegram.org/bot"))


def _dicts(v: object) -> list[dict]:
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def normal_label(v: object) -> str:
    return str((v.get("label") if isinstance(v, dict) else v) or "").strip().lower()


class Ledger:
    """Danh sách bằng chứng của một lần chạy. Mỗi mục: id, tool, kind, label, file, line, text, strong;
    IOC có thêm `ioc_type`, `value`."""

    def __init__(self, root: Path | None = None, package: str = "") -> None:
        self.root = root
        self.package = package
        self.items: list[dict] = []
        self._seen: dict[tuple, dict] = {}
        self._lines: dict[str, list[str]] = {}
        self._live: dict[str, str] = {}

    # ----- ghi bằng chứng -----

    def source_lines(self, file: str) -> list[str]:
        """Các dòng của một file trong gói ([] nếu không đọc được)."""
        self.code_line(file, 1)
        return self._lines.get(file, [])

    def add_shown(self, file: str, a: int, b: int) -> dict:
        """Đoạn mã do CODE đưa ở bước kiểm chứng. Chỉ tính là bằng chứng trong mã khi mô hình thật sự trích nó."""
        return self._add("read_file", "code", f"đoạn mã dòng {a}-{b}", file, a, shown=True)

    def cited_ids(self, final: object) -> set[str]:
        """Mã E có thật mà mô hình trích trong behaviors."""
        return {i["id"] for i in self._by_id((final or {}).get("behaviors") if isinstance(final, dict) else None)}

    def code_line(self, file: str, line: int) -> str:
        """Dòng mã thật trong gói ('' nếu không đọc được hoặc đường dẫn ra ngoài gói)."""
        if self.root is None or not file or line <= 0:
            return ""
        if file not in self._lines:
            self._lines[file] = []
            base = self.root.resolve()
            p = (base / file).resolve()
            try:
                if base in p.parents and p.is_file() and p.stat().st_size <= MAX_FILE:
                    self._lines[file] = p.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                pass
        ls = self._lines[file]
        return ls[line - 1].strip() if line <= len(ls) else ""

    def only_in_docs(self, file: str, value: str) -> bool:
        """Địa chỉ chỉ nằm trong comment, docstring hoặc link trang chủ của file: tài liệu của gói, không phải IOC."""
        raw = "\n".join(self.source_lines(file))
        if not value or value not in raw:       # không đọc được file, hoặc giá trị lấy từ lớp mã đã giải: không kết luận
            return False
        if file not in self._live:
            self._live[file] = live_code(raw, PurePosixPath(file).suffix.lower())
        return value not in self._live[file]

    def _add(self, tool: str, kind: str, label: str, file: object = "", line: object = 0, text: object = "",
             strong: bool = False, **extra: object) -> dict:
        f, n = _rel(file), _int(line)
        key = (tool, kind, label, f, n, str(extra.get("value", "")))
        if key in self._seen:
            return self._seen[key]
        it = {"id": f"E{len(self.items) + 1}", "tool": tool, "kind": kind, "label": _one(label), "file": f, "line": n,
              "text": _one(text if kind == "decoded" else self.code_line(f, n) or text), "strong": strong, **extra}
        self.items.append(it)
        self._seen[key] = it
        return it

    def _add_iocs(self, tool: str, iocs: object, file: str = "") -> list[dict]:
        out: list[dict] = []
        rows = [i for i in _dicts(iocs) if i.get("value") and not i.get("common") and not i.get("private")]
        url_hosts = {_host(str(i["value"])) for i in rows if "://" in str(i["value"])}
        for i in rows:
            v = str(i["value"])
            if i.get("type") == "domain" and v.lower() in url_hosts:
                continue        # đã có URL đầy đủ của tên miền này
            if len(out) >= MAX_IOCS:
                break
            out.append(self._add(tool, "ioc", f"IOC {i.get('type', '')}", i.get("file") or file, i.get("line"),
                                 ioc_type=str(i.get("type", "")), value=v))
        return out

    def add_triage(self, meta: dict, tri: dict) -> list[dict]:
        """Tín hiệu triage và IOC mà read_metadata tìm thấy trong mã."""
        got = [self._add("read_metadata", "signal", s.get("signal", ""), s.get("file"), s.get("line"))
               for s in _dicts(tri.get("signals"))[:MAX_SIGNALS]
               if not str(s.get("signal", "")).endswith("trong mã")]      # tín hiệu "n IOC trong mã": liệt kê riêng ở dưới
        return got + self._add_iocs("read_metadata", meta.get("iocs_in_code"))

    def add_output(self, tool: str, out: object, action_input: object = None) -> list[dict]:
        """Ghi phát hiện trong output của tool. Trả các mục liên quan (kể cả mục đã có từ trước)."""
        if not isinstance(out, dict) or out.get("error"):
            return []
        ai = action_input if isinstance(action_input, dict) else {}
        got: list[dict] = []
        if tool == "semgrep_scan":
            for r in _dicts(out.get("rules")):
                for f in _dicts(r.get("findings"))[:2]:
                    got.append(self._add(tool, "rule", f"{r.get('rule')} {r.get('severity', '')}".strip(), f.get("file"),
                                         f.get("line"), f.get("code"), str(r.get("severity", "")).upper() == "ERROR",
                                         message=_one(r.get("message", "")), behavior=str(r.get("behavior") or "")))
        elif tool == "guarddog_scan":
            # "capability-*" chỉ nói gói có khả năng gì (đọc file, gọi mạng), gói sạch nào cũng có: xếp cuối.
            rules = sorted(_dicts(out.get("triggered_rules")),
                           key=lambda r: str(r.get("rule", "")).startswith("capability-"))
            for r in rules:
                name = str(r.get("rule", ""))
                fs = _dicts(r.get("findings")) or [{"message": r.get("message") or r.get("detail") or ""}]
                for f in fs[: 1 if name.startswith("capability-") else 2]:
                    got.append(self._add(tool, "rule", name, f.get("file"), f.get("line"),
                                         f.get("code") or f.get("message"), name in STRONG_GUARDDOG,
                                         message=_one(f.get("message", "")), behavior=""))
        elif tool == "hash_lookup":
            osv = out.get("osv") if isinstance(out.get("osv"), dict) else {}
            for i in _osv_malicious({"package": self.package}, out)[:3]:      # chỉ khi tra đúng tên gói đang phân tích
                got.append(self._add(tool, "known", f"OSV {i}", text=f"OSV ghi nhận {osv.get('query', '')} là gói độc", strong=True))
            for name, e in (out.get("lookups") or {}).items():
                vt = e.get("virustotal") if isinstance(e, dict) else None
                if isinstance(vt, dict) and _int(vt.get("malicious")) > 0:
                    n = _int(vt["malicious"])
                    got.append(self._add(tool, "known", f"VirusTotal {name}", text=f"{n} engine báo độc: "
                                         f"{vt.get('suggested_label') or ''}", strong=n >= VT_STRONG))
        elif tool == "check_typosquat":
            if out.get("typosquat_suspected"):
                got.append(self._add(tool, "name", "tên giống gói phổ biến",
                                     text=json.dumps(out.get("suspected_targets"), ensure_ascii=False, default=str)))
        elif tool == "fuzzy_similarity":
            for m in _dicts(out.get("matches"))[:3]:
                got.append(self._add(tool, "family", f"giống mẫu {m.get('match_sample')}", m.get("file"), 0,
                                     f"họ {m.get('family')}, loại {m.get('behavior_type')}",
                                     family=str(m.get("family") or "")))
        elif tool == "read_file":
            rng = out.get("range") or [0, 0]
            path = out.get("resolved_path") or ai.get("path")
            if rng and rng[0]:
                got.append(self._add(tool, "code", f"đoạn mã dòng {rng[0]}-{rng[-1]}", path, rng[0]))
            got += self._add_iocs(tool, out.get("iocs_in_view"), _rel(path))
        elif tool == STATIC:
            got = [self._add(tool, "static", f"tĩnh: {s.get('why', '')}", s.get("file"), s.get("line"), strong=True, message=str(s.get("why", "")))
                   for s in _dicts(out.get("signals")) if s.get("level") == "manh"]
            got += [self._add(tool, "fact", f"{t.get('id')} {t.get('why', '')}", t.get("file"), t.get("line"), t.get("code"))
                   for t in _dicts(out.get("techniques"))]
            got += [self._add(tool, "layer", "lớp mã đã gỡ" if x.get("ran") else "chuỗi đã gỡ", x.get("file"), x.get("line"), x.get("preview"))
                    for x in _dicts(out.get("layers"))[:5]]
            got += [self._add(tool, "ioc", f"IOC {i.get('type', '')}", i.get("file"), i.get("line"), ioc_type=str(i.get("type", "")),
                              value=str(i["value"])) for i in _dicts(out.get("iocs")) if i.get("value")]
            return got
        elif tool == "decode_string":
            if out.get("applied"):
                res = out.get("result") if isinstance(out.get("result"), dict) else {}
                file, _, line = str(out.get("source") or "").rpartition(":")
                label = "giải mã " + "+".join(map(str, out["applied"])) + (f" x{out['layers']} lớp" if out.get("layers") else "")
                # hidden: chuỗi nằm sẵn trong file của gói và giải ra mã, tức là gói cố giấu mã.
                got.append(self._add(tool, "decoded", label, file, line, res.get("text", ""),
                                     hidden=bool(file and out.get("looks_like_code"))))
            got += self._add_iocs(tool, [{**i, "line": 0} for i in _dicts(out.get("iocs"))])
        return got[:MAX_PER_TOOL]

    @staticmethod
    def _is_solid(i: dict) -> bool:
        """Đủ để đỡ kết luận malicious: rule, chuỗi đã giải mã, đoạn mã đã xem, tra cứu, giống mẫu đã biết, kênh webhook.
        Khả năng chung (capability-*), regex triage và URL thường thì gói sạch nào cũng có."""
        if i["kind"] == "ioc":
            return _is_channel(i.get("ioc_type"), i.get("value"))
        return i["kind"] not in ("signal", "name", "fact", "layer") and not i["label"].startswith("capability-")

    @staticmethod
    def _is_code(i: dict) -> bool:
        """Bằng chứng do đã xem mã của gói: rule scanner, chuỗi giải mã, file .py đã đọc. Không tính tra cứu
        (OSV, VirusTotal), tín hiệu triage và rule capability-* của GuardDog."""
        return (i["kind"] == "rule" and not i["label"].startswith("capability-")) or i["kind"] in ("decoded", "static") \
            or (i["kind"] == "code" and i["file"].endswith(".py") and not i.get("shown"))

    def has_code_evidence(self) -> bool:
        return any(self._is_code(i) for i in self.items)

    def hot_files(self, final: object) -> list[str]:
        """File có bằng chứng mạnh hoặc được mô hình trích: static_facts đọc các file này kể cả khi gói lớn."""
        cited = self.cited_ids(final)
        return list(dict.fromkeys(i["file"] for i in self.items if i["file"] and (i["strong"] or i["id"] in cited)))

    # ----- viết cho mô hình đọc -----

    @staticmethod
    def render(items: list[dict]) -> str:
        lines = []
        for i in items:
            loc = f" {i['file']}" + (f":{i['line']}" if i["line"] else "") if i["file"] else ""
            body = str(i["value"]) if i["kind"] == "ioc" else i["text"]
            msg = f" | {i['message']}" if i.get("message") and i["message"] != i["text"] else ""
            lines.append(f"{i['id']} [{i['label']}]{loc}{msg}" + (f" | {body}" if body else ""))
        return "\n".join(lines)

    def observe(self, tool: str, out: object, action_input: object, fallback: str) -> str:
        """Observation gọn: danh sách bằng chứng có mã E, cộng phần thông tin chung còn cần của tool.
        `fallback` là output rút gọn kiểu cũ, dùng cho tool không có cách viết riêng hoặc khi tool lỗi."""
        if not isinstance(out, dict) or out.get("error"):
            return fallback
        items = self.add_output(tool, out, action_input)
        ev = self.render(items)
        if tool in ("semgrep_scan", "guarddog_scan"):
            errs = out.get("errors")
            tail = f"\nlỗi khi quét: {_one(json.dumps(errs, ensure_ascii=False, default=str), 200)}" if errs else ""
            return (ev or "Không có rule nào kích hoạt.") + tail
        if tool == "hash_lookup":
            keep: dict[str, object] = {}
            osv, pypi = out.get("osv"), out.get("pypi")
            if isinstance(osv, dict):
                keep["osv"] = {k: osv[k] for k in ("malicious_ids", "skipped", "error") if k in osv}
            if isinstance(pypi, dict):
                keep["pypi"] = {k: pypi[k] for k in ("on_pypi", "yanked", "release_count", "first_upload", "skipped", "error")
                                if k in pypi and not (k == "yanked" and not pypi[k])}   # "yanked": false từng bị đọc thành đã yanked
            pkg = (out.get("lookups") or {}).get("package")
            for svc in ("virustotal", "otx") if isinstance(pkg, dict) else ():
                s = pkg.get(svc)
                if isinstance(s, dict):
                    keep[svc] = {k: s[k] for k in ("found", "malicious", "undetected", "suggested_label", "pulse_count",
                                                   "families", "skipped", "error") if s.get(k) is not None}
            info = "\n".join(f"{k}: {json.dumps(v, ensure_ascii=False, default=str)}" for k, v in keep.items())
            return "\n".join(x for x in (ev, info) if x)
        if tool == "fuzzy_similarity":
            return ev or f"Không giống mẫu nào trong chỉ mục ({out.get('index_size', 0)} mẫu)."
        if tool == "read_file":
            body = str(out.get("content", ""))
            cut = "\n… (cắt, đọc tiếp bằng start_line)" if len(body) > MAX_READ_CHARS else ""
            return "\n".join(x for x in (ev, f"(file có {out.get('file_lines', '?')} dòng)", body[:MAX_READ_CHARS] + cut) if x)
        return "\n".join(x for x in (ev, fallback) if x)

    # ----- đổi báo cáo ngắn của mô hình thành báo cáo đủ schema -----

    def _by_id(self, v: object) -> list[dict]:
        ids = _ID_RE.findall(v if isinstance(v, str) else json.dumps(v, ensure_ascii=False, default=str))
        idx = {i["id"]: i for i in self.items}
        return [idx[x] for x in dict.fromkeys(ids) if x in idx]

    def _by_location(self, ev: object) -> list[dict]:
        """Mô hình vẫn viết evidence kiểu cũ {tool, file, line}: chỉ nhận khi trùng file với một mục trong sổ."""
        if not isinstance(ev, dict) or not _rel(ev.get("file")):
            return []
        f, n = _rel(ev["file"]), _int(ev.get("line"))
        same = [i for i in self.items if i["file"] and (i["file"] == f or f.endswith("/" + i["file"]) or i["file"].endswith("/" + f))]
        return sorted(same, key=lambda i: abs(i["line"] - n))[:1]

    @staticmethod
    def _evidence(i: dict) -> dict:
        ev = {"tool": i["tool"], "file": i["file"], "line": i["line"], "snippet": i["text"] or i["label"]}
        if i["kind"] in ("code", "signal") and not i["text"]:
            ev["snippet"] = ""
        return ev

    def _ioc_rows(self, claimed: object, hot: set[str], flagged: bool, malicious: bool = False) -> list[dict]:
        rows: list[dict] = []
        used: set[str] = set()
        known = {str(i["value"]).rstrip("/").lower(): i for i in self.items if i["kind"] == "ioc"}

        def add(i: dict, by_agent: bool = False) -> None:
            if i["value"] in used or len(used) >= MAX_REPORT_IOCS or _TEMPLATE_RE.search(str(i["value"])) \
                    or is_public_service(i["ioc_type"], i["value"]) or is_weak_ioc(i["ioc_type"], i["value"]):
                return
            if i["ioc_type"] in ("url", "domain", "ip") and self.only_in_docs(i["file"], str(i["value"])):
                return
            used.add(i["value"])
            row = {"type": i["ioc_type"], "value": i["value"],
                   "evidence": {k: i[k] for k in ("tool", "file", "line")}}
            rows.append({**row, "added_by": "agent"} if by_agent else row)
            # Tên miền/IP trong URL là một IOC riêng (chặn ở DNS, tường lửa); bỏ qua dịch vụ nhiều người dùng chung.
            host = _host(str(i["value"])) if i["ioc_type"] == "url" else ""
            if flagged and host and "." in host and host not in SHARED_HOSTS and not any(r["value"] == host for r in rows):
                used.add(host)
                rows.append({**row, "type": "ip" if _IP_RE.fullmatch(host) else "domain", "value": host, "added_by": "agent"})

        for c in claimed if isinstance(claimed, list) else []:
            hits = [i for i in self._by_id(c) if i["kind"] == "ioc"]
            val = str(c.get("value", "") if isinstance(c, dict) else c).strip()
            if not hits and (m := known.get(val.rstrip("/").lower())):
                hits = [m]
            for i in hits:
                add(i)
            if not hits and not self._by_id(c) and val:
                # Không có trong output tool nào: để finalize loại và đếm vào unsupported_claims.
                rows.append({"type": str(c.get("type", "")) if isinstance(c, dict) else "", "value": val, "evidence": None})
        if flagged:
            # Mô hình nhỏ hay quên IOC: thêm IOC nằm trong chính file có bằng chứng của hành vi.
            for i in self.items:
                if i["kind"] == "ioc" and i["tool"] != STATIC and i["ioc_type"] != "path" and (i["file"] in hot or not i["file"]):
                    add(i, by_agent=True)
        if malicious:
            # static_facts chỉ đọc file có bằng chứng hoặc file tự chạy và đã lọc địa chỉ chung nên lấy cả đường dẫn. Gói mới
            # nghi ngờ thì không: đo 31/12 trên 200 gói, làm vậy chủ yếu thêm địa chỉ của gói sạch.
            for i in self.items:
                if i["kind"] == "ioc" and i["tool"] == STATIC:
                    add(i, by_agent=True)
        return drop_prefixes(rows)

    def floor(self, final: dict, why: list[dict]) -> dict:
        """Báo cáo benign bị chốt chặn (agent/guard.py) -> suspicious. Hành vi lấy từ chính bằng chứng mạnh; mô tả "lành"
        của mô hình chuyển sang unknowns để người xem lại thấy cả hai phía."""
        idx = {i["id"]: i for i in self.items}
        behaviors = [{"description": idx[e].get("message") or idx[e]["label"], "evidence": [e]}
                     for w in why for e in w["ids"] if e in idx]
        said = [str(b.get("description") or "") for b in _dicts(final.get("behaviors"))]
        unknowns = [str(u) for u in final["unknowns"]] if isinstance(final.get("unknowns"), list) else []
        unknowns.append("mô hình kết luận benign; code nâng lên suspicious, cần người xem lại: " + "; ".join(w["text"] for w in why))
        unknowns += [f"mô hình giải thích là lành: {_one(d)}" for d in said[:3] if d]
        return {**final, "verdict": {"label": "suspicious", "confidence": "medium"}, "behavior_type": "",
                "behaviors": behaviors, "iocs": [], "unknowns": unknowns}

    def clear(self, final: dict) -> dict:
        """Báo cáo suspicious không có gì đỡ (guard.clearable) -> benign/low, giữ nghi ngờ của mô hình trong unknowns."""
        said = [str(b.get("description") or "") for b in _dicts(final.get("behaviors"))]
        unknowns = [str(u) for u in final["unknowns"]] if isinstance(final.get("unknowns"), list) else []
        unknowns.append("mô hình nghi ngờ nhưng không tool nào tìm thấy hành vi độc, mã giấu hay địa chỉ lạ; code hạ xuống benign/low")
        unknowns += [f"điều mô hình nghi: {_one(d)}" for d in said[:3] if d]
        return {**final, "verdict": {"label": "benign", "confidence": "low"}, "behaviors": [], "iocs": [], "unknowns": unknowns}

    def promote(self, report: dict, why: list[dict]) -> dict:
        """Báo cáo (đã qua `expand`) đang suspicious nhưng có bằng chứng mạnh (guard.PROVEN) -> malicious. Thêm bằng chứng đó vào
        behaviors nếu mô hình chưa nêu."""
        idx = {i["id"]: i for i in self.items}
        behaviors = list(report["behaviors"])
        have = {e for b in behaviors for e in b.get("evidence_ids") or []}
        for e in dict.fromkeys(e for w in why for e in w["ids"]):
            if e in idx and e not in have:
                behaviors.append({"description": idx[e].get("message") or idx[e]["label"],
                                  "evidence": self._evidence(idx[e]), "evidence_ids": [e]})
        return {**report, "verdict": {"label": "malicious", "confidence": "medium"}, "behaviors": behaviors,
                "unknowns": report["unknowns"] + ["code nâng suspicious lên malicious vì có bằng chứng mạnh: "
                                                  + "; ".join(w["text"] for w in why)]}

    def expand(self, final: object, label: str | None, proven: bool = False) -> dict | None:
        """Báo cáo ngắn (behaviors kèm mã E) -> báo cáo đủ schema cho `finalize`. Không sửa `final`.
        `label` là verdict đã chuẩn hoá; `proven`: code sẽ nâng lên malicious ngay sau đó."""
        if not isinstance(final, dict):
            return None
        f = {k: v for k, v in final.items() if k not in ("attack", "yara_rule")}      # code điền, không nhận từ mô hình
        unknowns = [str(u) for u in f["unknowns"]] if isinstance(f.get("unknowns"), list) else []
        behaviors, cited = [], []
        for b in f["behaviors"] if isinstance(f.get("behaviors"), list) else []:
            if not isinstance(b, dict):
                b = {"description": str(b), "evidence": str(b)}
            desc = str(b.get("description") or "").strip()
            items = self._by_id(b.get("evidence")) or self._by_id(desc) or self._by_location(b.get("evidence"))
            if not items:
                behaviors.append({"description": desc, "evidence": None})
                continue
            cited += items
            if _CJK_RE.search(desc) or not desc:
                # qwen hay chuyển sang tiếng Trung: dùng mô tả tiếng Việt của chính bằng chứng, khỏi tốn một lượt viết lại.
                desc = next((i["message"] for i in items if i.get("message")), items[0]["label"])
            # Hiện bằng chứng chỉ đúng một dòng (rule, IOC) trước; "đoạn mã dòng a-b" chỉ trỏ tới dòng đầu của đoạn.
            shown = min(items, key=lambda i: i["kind"] == "code")
            behaviors.append({"description": desc, "evidence": self._evidence(shown),
                              "evidence_ids": [i["id"] for i in items]})
        f["behaviors"] = behaviors

        strong = [i for i in self.items if i["strong"]]
        solid = [i for i in cited if self._is_solid(i)]
        check = f.pop("check", None)
        fits = as_bool(check.get("fits_purpose")) if isinstance(check, dict) else None
        own_iocs = [r for r in self._ioc_rows(f.get("iocs"), set(), flagged=False) if r["evidence"] and _is_channel(r["type"], r["value"])]
        if label == "malicious" and not (strong or solid or own_iocs):
            f["verdict"] = {"label": "suspicious", "confidence": "low"}
            f["verdict_unsupported"] = True
            unknowns.append("mô hình kết luận malicious nhưng " + (
                "chỉ dựa vào dấu hiệu chung (khả năng đọc file, gọi mạng, URL, regex triage)" if cited
                else "không trích được bằng chứng nào") + "; hạ xuống suspicious/low")
        elif label == "malicious" and fits and not any(i["kind"] == "known" for i in strong):
            f["verdict"] = {"label": "suspicious", "confidence": "medium"}
            f["verdict_contradiction"] = True
            unknowns.append("mô hình kết luận malicious nhưng lại trả lời đoạn mã hợp với chức năng của gói; "
                            "hạ xuống suspicious/medium, cần người xem lại")
        elif label == "malicious" and not self.has_code_evidence() and not any(i.get("shown") for i in cited) and any(i["kind"] == "known" for i in strong):
            f["lookup_only"] = True
            unknowns.append("kết luận chỉ dựa vào tra cứu (OSV/VirusTotal), chưa xác nhận được hành vi độc trong mã")
        elif label == "benign" and strong:
            unknowns.append("mô hình kết luận benign dù có dấu hiệu mạnh, cần người xem lại: "
                            + "; ".join(f"{i['label']} {i['file']}:{i['line']}" if i["file"] else i["label"] for i in strong[:3]))

        hot = {i["file"] for i in cited + strong if i["file"]}
        malicious = proven or label == "malicious" and "verdict" in f and normal_label(f["verdict"]) != "suspicious"
        # Gói đã kết luận sạch thì không có IOC: mô hình hay liệt kê trang chủ, link tài liệu.
        f["iocs"] = [] if label == "benign" else self._ioc_rows(f.get("iocs"), hot, flagged=label in ("malicious", "suspicious"),
                                                               malicious=malicious)

        fam = f["family"] if isinstance(f.get("family"), dict) else {}
        btype = str(fam.get("behavior_type") or f.get("behavior_type") or "").strip().lower()
        sources = list(dict.fromkeys(i["label"] for i in self.items if i["kind"] in ("known", "family")))
        if label in ("malicious", "suspicious") and btype not in BEHAVIOR_TYPES:
            rule = [i for i in strong if i.get("behavior")]
            btype = next((i["behavior"] for i in rule if i["behavior"] != "other"), rule[0]["behavior"] if rule else "")
        families = [i["family"] for i in self.items if i.get("family")]
        name = families[0] if families else ""      # tên họ chỉ lấy từ fuzzy hash, không lấy tên mô hình tự đặt
        if label == "benign":
            btype, name, sources = "", "", []
        f["family"] = {"name": name, "behavior_type": btype if btype in BEHAVIOR_TYPES else "",
                       "confidence": fam.get("confidence") or "medium", "sources": sources}
        f["unknowns"] = unknowns
        return f
