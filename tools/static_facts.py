"""Tool `static_facts`: gỡ các lớp mã giấu rồi trích địa chỉ (IOC) và kỹ thuật ATT&CK kèm file:dòng. Không dùng LLM.

Vì sao có tool này (chấm lại 31/12/2026 với đủ đáp án): agent bỏ sót 113/225 IOC và 252/455 mã ATT&CK. Phần lớn nằm trong
chuỗi mã hoá nhiều lớp mà Semgrep không thấy, hoặc là kỹ thuật chưa rule nào ánh xạ tới.

Code tự chạy tool sau khi mô hình đã kết luận. `techniques` chỉ nói mã CÓ làm việc đó, gói sạch cũng có thể có (ví dụ đọc tên
máy) nên không dùng để kết luận. `signals` mới dùng cho kết luận (agent/guard.py):
- "manh": hành vi độc nằm ở file tự chạy khi cài hoặc import (setup.py, .pth, __init__.py) như gửi dữ liệu máy đi, tải về rồi
  chạy, mở reverse shell, giải mã rồi exec. Đo 31/12 trên 129 gói sạch (100 gói chấm, 29 gói train): không gói nào trúng.
- "nghi": hành vi tương tự nhưng ở module thường, phải có người gọi mới chạy. Vài gói sạch cũng có.

AN TOÀN: chỉ đọc file dạng text và tính tĩnh (tools/static_eval.py), không chạy, không import mã của mẫu.
"""

from __future__ import annotations

import ast
import re
import time
from pathlib import Path, PurePosixPath

from tools.common import SHARED_HOSTS, code_lines, extract_iocs, trunc, url_parts
from tools.static_eval import RUNNERS, Evaluator, Marshal, Unsupported, _b64, fold, parse

NAME = "static_facts"
DESCRIPTION = "Gỡ mã giấu và trích IOC, kỹ thuật ATT&CK kèm file:dòng. Code tự chạy sau kết luận, mô hình không cần gọi."
INPUT_SCHEMA = {"path": "'.'"}

SUFFIXES = {".py", ".pyw", ".pth", ".sh", ".ps1", ".bat", ".cmd", ".vbs", ".js"}
SKIP_DIRS = {"tests", "test", "testing", "docs", "doc", "examples", "example"}
MAX_FILE = 5_000_000
SMALL_PACKAGE = 15          # gói từ chừng này file mã trở xuống thì đọc hết; gói lớn chỉ đọc file được chỉ ra và file tự chạy
MAX_FILES = 40
MAX_LAYERS = 150
MAX_BLOBS = 80
MAX_SECONDS = 25.0
MAX_LINE = 20_000
NEAR_LINES = 12             # tải về rồi ghi/chạy phải nằm gần nhau mới tính là T1105
BLOCK_ON_ONE_LINE = 5       # dòng chứa từ chừng này "\\n" trở lên là cả khối mã nằm trong một chuỗi
PREVIEW = 160
MAX_IOCS = 40

# (mã, mô tả, mẫu). Tìm trên từng dòng mã đã bỏ comment và trên các lớp đã giải.
_RULES: list[tuple[str, str, str]] = [
    ("T1059.001", "chạy PowerShell", r"\bpowershell(?:\.exe)?\b|\bpwsh\b"),
    ("T1059.004", "chạy lệnh qua shell Unix", r"/bin/(?:ba|z|da)?sh\b|\b(?:ba)?sh\s+-[ic]\b|\|\s*(?:sudo\s+)?(?:ba)?sh\b|[\"'](?:ba)?sh[\"']\s*,|[\"']bash\s|[\"'][^\"'\n]*\w\.sh[\"']|[\"'](?:curl|chmod)[\"']\s*,|\bnohup\b|"
                  r"\b(?:system|popen|Popen|run|call|check_output|check_call|getoutput)\s*\(\s*f?[\"']+(?:curl|wget|chmod|sudo|nohup|echo)\b|[\"'][^\n]*\$\((?:curl|env|cat|whoami|hostname|grep)\b"),
    ("T1059.005", "chạy VBScript", r"\b[wc]script(?:\.exe)?\b|\.vbs\b"),
    ("T1059.006", "chạy mã Python bằng tiến trình riêng", r"\b(?:Popen|run|call|check_call|check_output)\s*\(\s*\[?\s*(?:sys\.executable|[\"']python3?(?:\.exe)?\b)"),
    ("T1059.007", "chạy JavaScript", r"[\"'](?:node|bun|deno)[\"']\s*,|\b(?:node|bun)\s+(?:-e|run)\b"),
    ("T1105", "tải file hoặc mã từ mạng về", r"\burlretrieve\s*\(|\bDownloadFile\b|\bDownloadString\b|\bInvoke-WebRequest\b|\biwr\b|\bwget\s+(?:-|http)|"
              r"\bcurl\b(?:(?!\$\()[^\n|]){0,200}\s-[a-zA-Z]*[oO]\b(?!\s*/dev/null)|\bcurl\b[^\n]{0,200}\|\s*(?:ba)?sh|\bbitsadmin\b"),
    ("T1197", "tải bằng BITS", r"\bbitsadmin\b|\bStart-BitsTransfer\b"),
    ("T1082", "lấy thông tin máy", r"\b(?:socket\.)?gethostname\s*\(|\bplatform\.(?:node|system|platform|uname|release|version|machine)\s*\(|"
              r"\bfrom platform import\b|\bCOMPUTERNAME\b|\buuid\.getnode\s*\(|\bpsutil\.(?:virtual_memory|cpu_count|disk_usage)\b|\bos\.uname\s*\(|\buname\b(?=\s+-|[\"'])|/proc/version\b|/etc/os-release\b|\bsysteminfo\b|\bgetfqdn\s*\(|\bwmic\s+(?:csproduct|cpu|os)\b"),
    ("T1552.001", "đọc thông tin đăng nhập trong file hoặc biến môi trường",
     r"\.aws[\\/]+credentials|\.git-credentials|\.pypirc|\.npmrc|\.netrc|\.docker[\\/]+config\.json|\.kube[\\/]+config|"
     r"[\"'/]\.env[\"']|(?:dict|str|dumps|repr|list)\s*\(\s*(?:dict\s*\(\s*)?os\.environ\s*[),]|=\s*os\.environ(?:\.copy\(\))?\s*[,)}]|"
     r"os\.environ\.items\s*\(|\bprintenv\b|\benv\s*\|\s*(?:base64|curl)|discord\w*[\\/]+Local Storage|Local Storage[\\/]+leveldb|\btdata\b|exodus\.wallet|\.electrum\b|\bwallet\.dat\b"),
    ("T1552.003", "đọc lịch sử lệnh", r"\.(?:bash|zsh|python|mysql|psql)_history"),
    ("T1552.004", "đọc khoá riêng", r"\bid_(?:rsa|ed25519|ecdsa|dsa)\b|\.ssh[\\/]"),
    ("T1552.005", "đọc tài khoản từ metadata của máy chủ đám mây", r"169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal"),
    ("T1555.003", "đọc mật khẩu, cookie của trình duyệt", r"\bLogin Data\b|\bCryptUnprotectData\b|\b(?:import|from) browser_cookie3\b|\bbrowser_cookie3\.\w|\bos_crypt\b|cookies\.sqlite|logins\.json"),
    ("T1005", "đọc file dữ liệu trên máy", r"\bopen\s*\(\s*[\"']/(?:flag|etc/(?:passwd|shadow))|\bcat\s+/(?:flag|etc/(?:passwd|shadow))"),
    ("T1113", "chụp màn hình", r"\bImageGrab\b|\bpyautogui\.screenshot\b|\bmss\.mss\b|\bscreencapture\b"),
    ("T1115", "đọc clipboard", r"\bGetClipboardData\b|\bpyperclip\.paste\b|\bGet-Clipboard\b|\bpbpaste\b"),
    ("T1056.001", "ghi phím", r"\bpynput\b|\bkeyboard\.on_press\b|\bGetAsyncKeyState\b|\bSetWindowsHookEx"),
    ("T1547.001", "tự chạy khi đăng nhập Windows", r"CurrentVersion\\+Run\b|Programs[\\/]+Startup\b|[\\/]Startup[\\/]|\bshell:startup\b"),
    ("T1053.003", "hẹn giờ bằng cron", r"\bcrontab\b"),
    ("T1053.005", "hẹn giờ bằng Task Scheduler", r"\bschtasks\b|\bRegister-ScheduledTask\b"),
    ("T1543.001", "tự chạy bằng LaunchAgent", r"\bLaunchAgents\b"),
    ("T1543.002", "tự chạy bằng systemd", r"\bsystemctl\s+(?:--user\s+)?(?:enable|start)\b|systemd[\\/]+(?:user|system)\b"),
    ("T1070.004", "tự xoá dấu vết", r"\b(?:os\.)?(?:remove|unlink)\s*\(\s*(?:__file__|sys\.argv)"),
    ("T1496", "đào tiền mã hoá", r"xmrig|stratum\+tcp|\bminexmr\b"),
    ("T1622", "phát hiện trình gỡ lỗi", r"\.gettrace\s*\(|\bIsDebuggerPresent\b"),
    ("T1003", "đọc bộ nhớ tiến trình", r"/proc/[^\s\"']{0,20}/(?:mem|maps)\b|\bMiniDumpWriteDump\b|\bcomsvcs\.dll\b|\bgcore\b|\bdump memory\b|\bgdb\b[^\n]*\s(?:-p|--pid|attach)\b"),
    ("T1027", "ghép chuỗi giấu lệnh", r"(?:chr\(\d+\)\s*\+\s*){3,}|\bchr\(\w+\)\s+for\s+\w+\s+in\s+\[\s*\d+,|\bpowershell\b[^\n]*\s-e(?:nc|ncodedcommand)?\s|\bmarshal\.loads\s*\("),
]
RULES = [(tid, why, re.compile(rx, re.I if tid in {"T1059.001", "T1105", "T1547.001"} else 0)) for tid, why, rx in _RULES]

_CONNECT = re.compile(r"\.connect\s*\(\s*\(|/dev/tcp/|\.connect_ex\s*\(")
_SHELL = re.compile(r"\bdup2\s*\(|\bpty\.spawn\b|/bin/(?:ba)?sh|\bcmd\.exe\b|\bsh -i\b|\bbash -i\b")
_FETCH = re.compile(r"\burlopen\s*\(|\brequests\.get\s*\(|\bhttpx\.get\s*\(|\bsession\.get\s*\(")
_SAVE = re.compile(r"\.write(?:_bytes|_text)?\s*\([^\n]*(?:\.content\b|\.text\b|\.read\s*\(|chunk|\bdata\b|\bresp\w*\b)|\bcopyfileobj\s*\(")
_CHMOD = re.compile(r"\bchmod\s*\([^\n]*0o?[0-7]*[1357]|\bchmod\s+(?:\+x|[0-7]*[1357])")
_SHELL_TRUE = re.compile(r"\bshell\s*=\s*True\b|\bos\.(?:system|popen)\s*\(")
_START = re.compile(r"\b(?:Popen|startfile|check_call|check_output)\s*\(|\bsubprocess\.(?:run|call)\s*\(|\bos\.(?:system|popen|exec\w+|spawn\w+)\s*\(")
_RUN = re.compile(r"(?<![\w.])(?:exec|eval)\s*\(")
# "data=" chỉ là gửi đi khi là tham số của lời gọi; "data = {}" là phép gán thường.
_SEND = re.compile(r"\b(?:get|urlopen|Request)\s*\([^\n]*[?&]\w+=(?:\{|%s|[\"']\s*[+%])|\.post\s*\(|\.put\s*\(|[(,]\s*(?:data|params)\s*=(?!=)|^\s*(?:data|params)=(?!=)|\bmethod\s*=\s*[\"'](?:POST|PUT)|\bcurl\b[^\n]*(?:-d\b|--data|-F\b|-X\s*POST|-T\b)|"
                   r"\.send(?:all)?\s*\(|\burlencode\s*\(")
_NET = re.compile(r"\burlopen\s*\(|\brequests\.\w+\s*\(|\bhttpx\.\w+\s*\(|\bHTTPS?Connection\s*\(|\bsocket\.socket\s*\(|\bcurl\b|\baiohttp\b|\burllib3\b|\.post\s*\(")
_DNS = re.compile(r"\b(?:gethostbyname|getaddrinfo)\s*\(\s*(?:f[\"']|[^\n]*[\"')\]\w]\s*\+)|\bnslookup\b|\bdns\.resolver\b")
_WEB_SERVICE = re.compile(r"/api/webhooks/(?!\d+/(?:your|xxx))|api\.telegram\.org|hooks\.slack\.com|\bWebhook\b|\bapi\.github\.com/(?:gists|repos)")
_C2_SERVICE = re.compile(r"discord\.com/api/v\d+/channels|\bdiscord\.Client\b|\bcommands\.Bot\s*\(|getUpdates\b")
_EXEC_REMOTE = re.compile(r"(?:exec|eval)\s*\([^\n]*(?:requests\.get|urlopen|httpx\.get|\.text\b|\.content\b|\.get\s*\()")
_DROPBOX = re.compile(r"oastify\.com|\boast\.|\boast-|webhook\.site|burpcollaborator|pipedream\.net|requestbin|interact\.sh")
_TUNNEL = re.compile(r"\.ngrok(?:-free)?\.(?:io|app|dev)|\.trycloudflare\.com")      # gói dùng ngrok thật cũng có, chỉ tính ở file tự chạy
_JS_OBFUSCATED = re.compile(r"\b_0x[0-9a-f]{4,}\b")
_COLLECT = {"T1005", "T1082", "T1033", "T1552.001", "T1552.003", "T1552.004", "T1552.005", "T1555.003", "T1113", "T1115", "T1056.001"}

_HIDER = re.compile(r"b64decode|b32decode|b85decode|z85decode|fromhex|unhexlify|decompress|decrypt|chr\s*\(|rot13|\[::-1\]")
_FILE_NAME = re.compile(r"(?:[\w.@ ~%$-]+[\\/])*[\w.@ -]{1,60}\.(?:exe|scr|dll|vbs|ps1|bat|cmd|sh|pyz|plist)", re.I)
_TMP_PATH = re.compile(r"(?:/var)?/tmp/[\w.@/-]{2,80}")
_FILE_ACTION = re.compile(r"\bopen\s*\(|join\s*\(|\bwrite|retrieve|Popen|startfile|system\s*\(|\brun\s*\(|\bcall\s*\(|\bcopy|\bmove|rename|replace\s*\(|DownloadFile|"
                          r"\s-[oO]\b|OutFile|\bdest\w*\s*=|\w*(?:file|path|name|exe|payload)\w*\s*=(?!=|\s*[\[({])", re.I)
_WIN_FILE = re.compile(r"\\([\w@ .-]{1,60}\.(?:exe|scr|dll|vbs|ps1|bat|cmd))(?=[\"'\s;,)&|`]|$)", re.I)
_COMMON_EXE = re.compile(r"(?:cmd|calc|powershell|pwsh|python\w*|pip\w*|[wc]script|explorer|chrome|msedge|edge|node|bun|taskkill|tasklist|schtasks|install|setup|run|build|lsass|svchost|"
                         r"discord\w*|opera\w*|firefox|brave\w*|vivaldi|yandex\w*|bash|sh|conhost|rundll32|regsvr32|reg|curl|wmic|attrib|steam|telegram|exodus|"
                         r"notepad|git|cl|gcc|make|configure)\.\w+", re.I)
_BARE_DOMAIN = re.compile(r"([\"'])(\.?(?:[a-z0-9-]+\.)+(?:com|net|org|io|buzz|top|xyz|site|online|info|fun|pro|me|cc|ru|cn|dev|app|sh|live|tk|cloud))\1", re.I)
_CURL_NO_SCHEME = re.compile(r"\b(?:curl|wget)\s+(?:-\S+\s+)*((?:\d{1,3}\.){3}\d{1,3}(?::\d+)?/[\w./-]+)")
_MONERO = re.compile(r"(?<![\w+/])[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}(?![\w+/])")
_SHELL_PROFILE = re.compile(r"/(\.(?:bash_)?profile|\.bashrc|\.zshrc)\b")
_READ_SYSTEM = re.compile(r"\bopen\s*\(\s*[\"'](/(?:flag|etc/(?:passwd|shadow))[\w.]*)")
_TEMP_JOIN = re.compile(r"gettempdir\(\)\s*,\s*([\"'])([\w .-]{2,60})\1")
_BOT_TOKEN = re.compile(r"(?<![\w:/])\d{8,10}:[A-Za-z0-9_-]{35}(?![\w-])")
_BROWSER_DATA = re.compile(r"Local State|Login Data|Cookies|leveldb|Local Storage|wallet|electrum|\.npmrc|\.pypirc|\.git-credentials|\.docker|\.kube|config[\\/]discord", re.I)
_IMAGE = re.compile(r"\.(?:png|jpe?g|gif|ico|svg|webp|css|woff2?)(?:$|[?#])", re.I)       # ảnh đại diện, biểu tượng của tin nhắn
_PLACEHOLDER = re.compile(r"your[-_]?\w*(?:token|webhook|key|id)|xxxx|example\.", re.I)
MANY_BARE_SITES = 6
MANY_TARGETS = 5
_TEMPLATE = re.compile(r"[{<$]|%[sd(]|\.\.\.|…")


def _aux(rel: str) -> bool:
    return bool(SKIP_DIRS & {p.lower() for p in PurePosixPath(rel).parts[:-1]})


def pick_files(root: Path, hot: list[str]) -> list[Path]:
    """File cần đọc: gói nhỏ thì mọi file mã; gói lớn thì file có bằng chứng (`hot`) và file tự chạy khi cài hoặc import."""
    files = []
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        if p.suffix.lower() in SUFFIXES and p.is_file() and not p.is_symlink() and not _aux(rel) and p.stat().st_size <= MAX_FILE:
            files.append((rel, p))
    if len(files) > SMALL_PACKAGE:
        want = set(hot)
        files = [(r, p) for r, p in files if r in want or p.suffix == ".pth" or p.name == "setup.py"]
    files.sort(key=lambda x: (x[0] not in hot, x[0].count("/"), x[0]))
    return [p for _, p in files[:MAX_FILES]]


def _blank_docstrings(text: str) -> str:
    """Bỏ nội dung docstring (link tài liệu, ví dụ), giữ nguyên số dòng."""
    tree = parse(text)
    if tree is None:
        return text
    lines = text.split("\n")
    for n in ast.walk(tree):
        body = getattr(n, "body", None)
        if isinstance(n, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and body and isinstance(body[0], ast.Expr) \
                and isinstance(body[0].value, ast.Constant) and isinstance(body[0].value.value, str):
            a, b = body[0].lineno, body[0].end_lineno or body[0].lineno
            if b > a:
                lines[a - 1] = lines[a - 1][:body[0].col_offset] + "''"
                lines[a:b] = [""] * (b - a)
    return "\n".join(lines)


_SETUP_LINKS = {"url", "author_url", "maintainer_url", "download_url", "project_urls"}


def live_code(text: str, suffix: str = ".py") -> str:
    """Phần mã thật sự chạy: bỏ comment, docstring và link gói tự khai trong `setup(url=..., project_urls=...)`.
    Dùng để biết một địa chỉ có nằm trong mã hay chỉ nằm trong tài liệu. Mã có đọc `__doc__` thì giữ docstring."""
    if suffix in (".py", ".pyw"):
        if "__doc__" not in text:
            text = _blank_docstrings(text)
        links = [k.value for n in ast.walk(parse(text) or ast.Module([], [])) if isinstance(n, ast.Call)
                 and (n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", "")) == "setup"
                 for k in n.keywords if k.arg in _SETUP_LINKS]
        lines = text.split("\n")
        for c in (c for v in links for c in ast.walk(v) if isinstance(c, ast.Constant) and isinstance(c.value, str) and c.value):
            for i in range(c.lineno - 1, min(c.end_lineno or c.lineno, len(lines))):
                lines[i] = lines[i].replace(c.value, "")
        text = "\n".join(lines)
    return "\n".join(code_lines(text, suffix))


def _bodies(tree: ast.Module) -> list[tuple[ast.AST, list[ast.stmt]]]:
    """[(lời gọi, thân hàm hoặc module chứa nó)]."""
    out = []

    def walk(n: ast.AST, body: list[ast.stmt]) -> None:
        for c in ast.iter_child_nodes(n):
            if isinstance(c, ast.Call):
                out.append((c, body))
            walk(c, c.body if isinstance(c, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) else body)
    try:
        walk(tree, tree.body)
    except RecursionError:
        pass
    return out


def _text(v: object) -> str:
    if isinstance(v, Marshal):
        return "\n".join(s.decode("latin1") for s in re.findall(rb"[ -~]{5,400}", v))
    return v.decode("utf-8", errors="replace") if isinstance(v, bytes) else v if isinstance(v, str) else ""


def _try_blobs(ev: Evaluator, arg: ast.AST, why: str, tree: ast.Module) -> list[tuple[int, str]]:
    m = re.fullmatch(r"tên (\w+)", why)
    if not m:
        return []
    out = []
    blobs = [n for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, (str, bytes)) and len(n.value) >= 200]
    for n in blobs[:MAX_BLOBS]:
        keep = dict(ev.vars)                # giá trị tính từ chuỗi này không được dùng lại cho chuỗi sau
        ev.vars[m[1]] = n.value
        try:
            if (text := _text(ev.value(arg))) and text != n.value:
                out.append((n.lineno, text))
        except Unsupported:
            pass
        ev.vars = keep
    return out


def unwrap(tree: ast.Module, parent: Evaluator | None, deadline: float, seen: set[int], depth: int = 0) -> list[tuple[int, str, str]]:
    """[(dòng, mã hoặc chuỗi đã gỡ, loại)] cho mọi lớp, từ ngoài vào trong. Loại: "ran" (qua exec/eval), "text" (chuỗi giấu),
    "stmt" (câu lệnh viết lại với giá trị thật). Dòng là dòng trong đoạn mã đang xét."""
    ev = Evaluator(tree, parent, deadline)
    out: list[tuple[int, str, str]] = []

    def deeper(line: int, text: str, kind: str) -> None:
        if hash(text) in seen or not text.strip() or depth >= MAX_LAYERS or time.monotonic() > deadline:
            return
        seen.add(hash(text))
        out.append((line, text, kind))
        if ("(" in text or "=" in text) and (inner := parse(text)):
            out.extend((line, t, k) for _, t, k in unwrap(inner, ev, deadline, seen, depth + 1))

    for n, body in _bodies(tree):
        if not n.args:                      # type: ignore[attr-defined]
            continue
        arg = n.args[0]                     # type: ignore[attr-defined]
        if isinstance(arg, ast.List):       # subprocess.Popen([sys.executable, "-c", ma])
            at = next((i for i, x in enumerate(arg.elts[:-1]) if isinstance(x, ast.Constant) and x.value == "-c"), None)
            if at is None:
                continue
            arg = arg.elts[at + 1]
        elif ev.name(n.func) not in RUNNERS or isinstance(arg, ast.Constant):      # type: ignore[attr-defined]
            continue
        try:
            v = arg.value if isinstance(arg, ast.Constant) else ev.value(arg)
        except Unsupported:
            try:
                v = ev.value(arg, ev.run_before(body, n.lineno))      # type: ignore[attr-defined]
            except Unsupported as e:
                # Vòng lặp exec từng đoạn trong một từ điển chuỗi mã hoá: thử công thức giải với từng chuỗi dài trong file.
                for ln, text in _try_blobs(ev, arg, str(e), tree):
                    deeper(ln, text, "ran")
                continue
        if text := _text(v):
            deeper(n.lineno, text, "ran")      # type: ignore[attr-defined]
    strings, stmts = fold(tree, parent, deadline)
    for ln, s in strings:
        if len(s) >= 200:
            deeper(ln, s, "text")
        elif len(s) > 3 and hash(s) not in seen:
            seen.add(hash(s))
            out.append((ln, repr(s), "text"))
    out += [(ln, s, "stmt") for ln, s in stmts]
    return out


def _powershell_layers(text: str) -> list[tuple[int, str]]:
    """powershell -EncodedCommand <base64 UTF-16>."""
    out = []
    for ln, line in enumerate(text.splitlines(), 1):
        if m := re.search(r"\s-e(?:nc|ncodedcommand)?\s+[\"']?([A-Za-z0-9+/=]{40,})", line[:200_000], re.I):
            try:
                out.append((ln, _b64(m[1]).decode("utf-16-le")))
            except (ValueError, UnicodeDecodeError):
                continue
    return out


def _uses_fetched(lines: list[str]) -> bool:
    """Nội dung vừa tải có được ghi ra file hoặc exec không: cùng dòng, hoặc qua biến nhận kết quả trong vài dòng sau."""
    for n, ln in enumerate(lines):
        # Cả khối mã nằm trong một dòng exec('...\\n...'): lớp trong đã được gỡ và xét riêng, ở đây "cùng dòng" không nói lên gì.
        if not _FETCH.search(ln) or ln.count("\\n") >= BLOCK_ON_ONE_LINE:
            continue
        names = re.findall(r"^\s*(\w+)\s*=(?!=)|\bas\s+(\w+)\s*:", ln)
        got = {x for pair in names for x in pair if x}
        for later in (x for x in lines[n:n + NEAR_LINES] if x.count("\\n") < BLOCK_ON_ONE_LINE):
            if _EXEC_REMOTE.search(later) or _SAVE.search(later):
                return True
            words = set(re.findall(r"\w+", later))
            if got & words:
                if _RUN.search(later):
                    return True
                if m := re.match(r"\s*(\w+)\s*=(?!=)", later):      # code = r.read(); exec(code)
                    got.add(m[1])
    return False


def _techniques(lines: list[str]) -> dict[str, tuple[int, str]]:
    """{mã: (dòng, mô tả)} cho một đoạn mã đã bỏ comment."""
    got: dict[str, tuple[int, str]] = {}

    def first(rx: re.Pattern[str]) -> int:
        return next((n for n, ln in enumerate(lines, 1) if rx.search(ln)), 0)

    for tid, why, rx in RULES:
        if n := first(rx):
            got[tid] = (n, why)
    if (n := first(_CHMOD)) and any(_SHELL_TRUE.search(ln) for ln in lines):
        got.setdefault("T1059.004", (n, "cấp quyền chạy cho file rồi chạy qua shell"))
    fetch, send, net = first(_FETCH), first(_SEND), first(_NET)
    if fetch and _uses_fetched(lines):
        got.setdefault("T1105", (fetch, "tải nội dung từ mạng rồi ghi ra file hoặc chạy"))
    if n := first(_EXEC_REMOTE):
        got.setdefault("T1059.006", (n, "exec mã Python tải từ mạng"))
    if (n := first(_CONNECT)) and first(_SHELL):
        got["T1095"] = (n, "nối socket thô tới máy điều khiển")
        got.setdefault("T1059.004", (first(_SHELL), "gắn shell vào kết nối"))
    if n := first(_C2_SERVICE):
        got["T1102"] = (n, "điều khiển qua dịch vụ web (Discord, Telegram)")
    if _COLLECT & set(got):
        if (n := first(_WEB_SERVICE)) and net:
            got["T1567"] = (n, "gửi dữ liệu qua webhook hoặc bot")
        elif net and send:
            got["T1041"] = (send, "gửi dữ liệu thu được tới máy chủ")
        if n := first(_DNS):
            got["T1048.003"] = (n, "gửi dữ liệu qua truy vấn DNS")
    return got


def _install_hook(text: str) -> int:
    """Dòng `def run` của lớp cài đặt tuỳ biến trong setup.py làm việc khác ngoài gọi lại bản gốc (0 nếu không có)."""
    tree = parse(text)
    if tree is None or "cmdclass" not in text:
        return 0
    for c in ast.walk(tree):
        for f in c.body if isinstance(c, ast.ClassDef) else []:
            if isinstance(f, ast.FunctionDef) and f.name in ("run", "__init__", "initialize_options", "finalize_options"):
                calls = [ast.unparse(x.func) for x in ast.walk(f) if isinstance(x, ast.Call)]
                if any(not re.search(r"(?:^super$|super\(.*\)|install|develop|egg_info|build\w*|sdist|_command)(?:\.\w+)*$", x) and x != "print" for x in calls):
                    return f.lineno
    return 0


def _signals(lines: list[str], tech: dict[str, tuple[int, str]], place: str, ran: bool) -> list[tuple[str, int, str]]:
    """[(mức, dòng, lý do)]. `place`: "setup" (setup.py, .pth), "init" (__init__.py) hoặc "module"."""
    def line(rx: re.Pattern[str]) -> int:
        return next((n for n, ln in enumerate(lines, 1) if rx.search(ln)), 0)

    auto = {"setup": "tự chạy khi cài gói hoặc mở Python", "init": "tự chạy khi import"}.get(place, "")
    out: list[tuple[str, int, str]] = []

    def add(strong: bool, n: int, why: str) -> None:
        if n:
            out.append(("manh" if strong else "nghi", n, f"{why}, {auto}" if auto else why))

    send = next((tech[t][0] for t in ("T1567", "T1041", "T1048.003") if t in tech), 0)
    add(bool(auto), line(_EXEC_REMOTE), "tải mã từ mạng rồi exec")
    add(True, tech.get("T1095", (0,))[0], "mở reverse shell tới máy điều khiển")
    add(True, line(_DROPBOX), "gửi dữ liệu tới hộp thư hứng request (webhook.site, oastify...)")
    add(bool(auto), line(_TUNNEL) if auto else 0, "gửi dữ liệu qua đường hầm tạm (ngrok, trycloudflare)")
    add(place == "setup", send, "thu thập thông tin máy hoặc tài khoản rồi gửi đi")
    add(bool(auto) or bool(send), tech["T1555.003"][0] if "T1555.003" in tech and send else 0, "đọc mật khẩu, cookie trình duyệt rồi gửi đi")
    add(bool(auto), tech.get("T1105", (0,))[0], "tải file hoặc mã từ mạng rồi dùng")
    add(place == "setup", tech.get("T1059.001", (0,))[0], "chạy PowerShell")
    add(False, tech.get("T1102", (0,))[0], "nhận lệnh qua dịch vụ web")
    if ran:
        add(bool(auto), 1, "giải mã mã Python bị giấu rồi exec")
    return out


def _runs_code(lines: list[str]) -> int:
    """Dòng đầu tiên gọi mạng, tiến trình hoặc exec trong một file tự chạy."""
    return next((n for n, ln in enumerate(lines, 1) if _RUN.search(ln) or _START.search(ln) or _NET.search(ln) and "import" not in ln), 0)


def _iocs(text: str, line0: int | None) -> list[dict]:
    """IOC trong một đoạn mã. `line0`: dòng ngoài cùng khi đoạn này là lớp đã giải."""
    out = []

    def add(t: str, v: str, ln: int) -> None:
        out.append({"type": t, "value": trunc(v, 200), "line": line0 or ln})

    # Nhiều trang đăng nhập đứng trần cạnh nhau (gmail, steam, xbox...) là danh sách mục tiêu bị trộm, không phải máy của kẻ tấn công.
    found = extract_iocs(text, 120)
    bare = {str(i["value"]) for i in found if i["type"] == "url" and not url_parts(str(i["value"]))[1].strip("/")}
    listed = bare if len(bare) >= MANY_BARE_SITES else set()
    # Danh sách dài file tài khoản, khoá, lịch sử lệnh là mục tiêu của mã trộm (đã thể hiện ở T1552), không phải dấu vết riêng của nó.
    targets = {str(i["value"]) for i in found if i["type"] == "path"}
    for i in found:
        if i.get("common") or i.get("private") or i["type"] == "domain":      # tên miền trong URL do sổ bằng chứng tự tách
            continue
        v = str(i["value"])
        if i["type"] == "path" and (_BROWSER_DATA.search(v) or len(targets) > MANY_TARGETS):     # tên file của trình duyệt là mục tiêu, đã thể hiện ở T1555.003
            continue
        if _PLACEHOLDER.search(v) or v in listed or i["type"] == "url" and _IMAGE.search(v):
            continue
        if url_parts(v)[0] in SHARED_HOSTS and re.search(r"/(?:raw|bot|webhooks|download)?/?$", v):      # "https://pastebin.com/raw" + mã ghép sau
            continue
        if m := _TEMPLATE.search(v):        # giữ phần cố định trước chỗ điền biến, miễn là tên miền đã trọn vẹn
            v = v[:m.start()]
            if "/" not in v.split("://", 1)[-1]:        # "http://{host}", "http://a{x}.com": chưa biết tên miền
                continue
            v = re.sub(r"&[\w.-]+=$|/\?[\w.-]+=$", "", v)
            if url_parts(v)[0] in SHARED_HOSTS or not url_parts(v)[0]:
                continue
        add(str(i["type"]), v.rstrip("?"), int(i["line"]))
    lines = text.splitlines()
    dns = any(_DNS.search(ln) for ln in lines)
    for n, ln in enumerate(lines, 1):
        ln = ln[:MAX_LINE]
        if dns:                                 # tên miền nhận dữ liệu qua DNS không nằm trong URL nào
            for m in _BARE_DOMAIN.finditer(ln):
                add("domain", m[2].lstrip("."), n)
        for m in _CURL_NO_SCHEME.finditer(ln):  # curl 1.2.3.4/java
            add("url", "http://" + m[1], n)
        for m in _MONERO.finditer(ln):
            add("token", m[0], n)
        for m in _READ_SYSTEM.finditer(ln):
            add("path", m[1], n)
        for m in _SHELL_PROFILE.finditer(ln):
            if _FILE_ACTION.search(ln):
                add("path", m[1], n)
        for m in _BOT_TOKEN.finditer(ln):
            add("token", m[0], n)
        for m in _TEMP_JOIN.finditer(ln):       # os.path.join(tempfile.gettempdir(), ".kh")
            if not re.search(r"\.(?:txt|log|json|csv|db|zip|png|jpe?g)$", m[2], re.I):       # file tạm chứa dữ liệu, không phải mã thả xuống
                add("path", m[2], n)
        for m in _TMP_PATH.finditer(ln):
            add("path", m[0].rstrip("./"), n)
        # Tên file trần chỉ tính khi dòng đó ghi, tải hoặc chạy file; danh sách tiến trình ("steam.exe", "chrome.exe") thì không.
        acts = bool(_FILE_ACTION.search(ln))
        names = [q[2].strip() for q in re.finditer(r"([\"'])((?:(?!\1).){3,200})\1", ln)]
        names = [v for v in names if _FILE_NAME.fullmatch(v)] + [m[1] for m in _WIN_FILE.finditer(ln) if acts or re.search(r"[{%$]", ln)]
        for v in names:
            v = v.replace("\\\\", "\\")
            if re.search(r"[{%<]", v):          # C:\\Users\\{user}\\...\\a.exe: chỉ tên file là cố định
                v = re.split(r"[\\/]", v)[-1]
            v = v.removeprefix("./").lstrip("\\/")
            if (acts or "/" in v or "\\" in v) and _FILE_NAME.fullmatch(v) and not _COMMON_EXE.fullmatch(v):
                add("path", v, n)
    return out


def run(input: dict) -> dict:
    root = Path(str(input.get("path") or "."))
    hot = [str(x) for x in input.get("_files") or []]
    deadline = time.monotonic() + MAX_SECONDS
    layers: list[dict] = []
    iocs: list[dict] = []
    tech: dict[str, dict] = {}
    signals: dict[tuple[str, str], dict] = {}
    seen: set[tuple[str, str]] = set()
    files = pick_files(root, hot)

    def note(rel: str, tid: str, line: int, why: str, code: str, how: str = "") -> None:
        tech.setdefault(tid, {"id": tid, "why": why + how, "file": rel, "line": line, "code": trunc(code.strip(), PREVIEW)})

    for p in files:
        rel = p.relative_to(root).as_posix()
        text = p.read_text(encoding="utf-8", errors="replace")
        suffix = p.suffix.lower()
        if suffix in (".py", ".pyw"):
            text = _blank_docstrings(text)
        lines = [x[:MAX_LINE] for x in code_lines(text, ".py" if suffix in (".pyw", ".pth") else suffix)]
        body = "\n".join(lines)
        parts: list[tuple[int | None, list[str]]] = [(None, lines)]
        ran_at: set[int] = set()
        if suffix in (".py", ".pyw", ".pth"):
            trees = [(0, parse(text))] if suffix != ".pth" else \
                [(n, parse(ln)) for n, ln in enumerate(text.splitlines(), 1) if ln.startswith(("import ", "import\t"))]
            for base, tree in trees:
                if tree is None or time.monotonic() > deadline:
                    continue
                stmts: list[tuple[int, str]] = []
                for ln, t, kind in unwrap(tree, None, deadline, set()):
                    at = base or ln
                    if kind == "stmt":
                        stmts.append((at, t))
                        continue
                    if len(t) > MAX_LINE and "\n" not in t and kind == "text":
                        continue
                    parts.append((at, [x[:MAX_LINE] for x in code_lines(t, ".py")]))
                    where = lines[at - 1] if at <= len(lines) else ""
                    if kind == "ran" or len(t) > 10 and _HIDER.search(where):
                        layers.append({"file": rel, "line": at, "ran": kind == "ran", "size": len(t), "preview": trunc(" ".join(t.split()), PREVIEW)})
                        note(rel, "T1027", at, "mã hoặc chuỗi bị mã hoá", where)
                    if kind == "ran":
                        ran_at.add(at)
                        note(rel, "T1059.006", at, "giải mã rồi chạy mã Python", where)
                if stmts:       # các câu lệnh viết lại đi cùng nhau để ghép được "lấy thông tin" với "gửi đi"
                    parts.append((stmts[0][0], [s for _, x in stmts for s in x.splitlines()]))
        for ln, t in [x for _, ls in list(parts) for x in _powershell_layers("\n".join(ls))]:
            parts.append((ln, t.splitlines()))
            note(rel, "T1027", ln, "lệnh PowerShell bị mã hoá", lines[ln - 1] if ln <= len(lines) else "")
        place = "setup" if p.name == "setup.py" or suffix == ".pth" else "init" if p.name == "__init__.py" else "module"
        if suffix == ".js" and len(_JS_OBFUSCATED.findall(text)) >= 200:
            signals[rel, "js"] = {"level": "nghi", "file": rel, "line": 1, "why": "gói Python mang theo JavaScript bị làm rối"}
        for at, ls in parts:
            how = " (trong lớp đã giải mã)" if at else ""
            found = _techniques(ls)
            for tid, (n, why) in found.items():
                note(rel, tid, at or n, why, ls[n - 1], how)
            for level, n, why in _signals(ls, found, place, at in ran_at and at is not None) if suffix in (".py", ".pyw", ".pth") else []:
                signals.setdefault((rel, why), {"level": level, "file": rel, "line": at or n, "why": why})
            for i in _iocs("\n".join(ls), at):
                key = (i["type"], i["value"].rstrip("/").lower())
                if key not in seen and len(iocs) < MAX_IOCS:
                    seen.add(key)
                    iocs.append({**i, "file": rel})
        autorun = p.name == "setup.py" or suffix == ".pth"
        if p.name == "setup.py" and (n := _install_hook(text)):
            note(rel, "T1059.006", n, "lớp cài đặt tuỳ biến chạy mã Python khi cài", lines[n - 1] if n <= len(lines) else "")
        if autorun and (n := _runs_code(lines)):
            note(rel, "T1059.006", n, "file tự chạy gọi mạng, tiến trình hoặc exec", lines[n - 1])
        if suffix == ".pth" and re.search(r"^import[ \t].*(?:exec|subprocess|system|Popen|urlopen)", body, re.M):
            note(rel, "T1546.018", 1, "file .pth tự chạy mỗi lần mở Python", lines[0] if lines else "")
    if key := next((i for i in iocs if i["type"] in ("webhook", "token")), None):
        signals[key["file"], "key"] = {"level": "nghi", "file": key["file"], "line": key["line"], "why": "webhook hoặc token ghi cứng trong mã"}
    return {"files_scanned": len(files), "layers": layers[:20], "layer_count": len(layers), "iocs": iocs,
            "signals": sorted(signals.values(), key=lambda s: (s["level"], s["file"], s["line"]))[:12],
            "techniques": sorted(tech.values(), key=lambda t: t["id"]),
            **({"note": "hết thời gian, có thể còn lớp chưa gỡ"} if time.monotonic() > deadline else {})}
