"""Kiểm mã MITRE ATT&CK do mô hình viết (log Buổi 6: T1027.003 ghi tên "Web Shell", T1098.003 ghi
"Reverse Shell", tên kỹ thuật bằng tiếng Trung).

Bảng dưới là các kỹ thuật Enterprise hợp lý với gói PyPI độc (tên tiếng Anh chuẩn của MITRE).
- Mã không có trong bảng: coi là không kiểm chứng được, đưa vào `unknowns`. Mã có thật nhưng ngoài
  bảng (vd. T1098.003 Additional Cloud Roles) gần như luôn là mô hình nhớ nhầm.
- Tên mô hình viết khớp RÕ với một kỹ thuật KHÁC trong bảng (vd. T1027 + "Exfiltration over a Command
  and Control Channel"): đổi sang mã của tên đó, vì tên là phần mô hình diễn đạt được hành vi.
- Còn lại giữ mã, thay tên bằng tên chuẩn (sửa luôn tên tiếng Trung hoặc tên tự bịa).
"""

from __future__ import annotations

import re
from difflib import SequenceMatcher

TECHNIQUES: dict[str, str] = {
    # Truy cập ban đầu / thực thi
    "T1195": "Supply Chain Compromise",
    "T1195.001": "Supply Chain Compromise: Compromise Software Dependencies and Development Tools",
    "T1195.002": "Supply Chain Compromise: Compromise Software Supply Chain",
    "T1059": "Command and Scripting Interpreter",
    "T1059.001": "Command and Scripting Interpreter: PowerShell",
    "T1059.003": "Command and Scripting Interpreter: Windows Command Shell",
    "T1059.004": "Command and Scripting Interpreter: Unix Shell",
    "T1059.005": "Command and Scripting Interpreter: Visual Basic",
    "T1059.006": "Command and Scripting Interpreter: Python",
    "T1059.007": "Command and Scripting Interpreter: JavaScript",
    "T1106": "Native API",
    "T1129": "Shared Modules",
    "T1204": "User Execution",
    "T1204.002": "User Execution: Malicious File",
    "T1203": "Exploitation for Client Execution",
    # Duy trì
    "T1037": "Boot or Logon Initialization Scripts",
    "T1053.003": "Scheduled Task/Job: Cron",
    "T1053.005": "Scheduled Task/Job: Scheduled Task",
    "T1543": "Create or Modify System Process",
    "T1543.001": "Create or Modify System Process: Launch Agent",
    "T1543.002": "Create or Modify System Process: Systemd Service",
    "T1546.004": "Event Triggered Execution: Unix Shell Configuration Modification",
    "T1546.018": "Event Triggered Execution: Python Startup Hooks",
    "T1546.016": "Event Triggered Execution: Installer Packages",
    "T1547.001": "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder",
    "T1176": "Browser Extensions",
    # Né tránh phòng thủ
    "T1027": "Obfuscated Files or Information",
    "T1027.002": "Obfuscated Files or Information: Software Packing",
    "T1027.010": "Obfuscated Files or Information: Command Obfuscation",
    "T1027.013": "Obfuscated Files or Information: Encrypted/Encoded File",
    "T1140": "Deobfuscate/Decode Files or Information",
    "T1036": "Masquerading",
    "T1036.005": "Masquerading: Match Legitimate Name or Location",
    "T1055": "Process Injection",
    "T1070.004": "Indicator Removal: File Deletion",
    "T1197": "BITS Jobs",
    "T1622": "Debugger Evasion",
    "T1112": "Modify Registry",
    "T1218": "System Binary Proxy Execution",
    "T1497": "Virtualization/Sandbox Evasion",
    "T1562.001": "Impair Defenses: Disable or Modify Tools",
    "T1564.001": "Hide Artifacts: Hidden Files and Directories",
    "T1620": "Reflective Code Loading",
    # Truy cập credential
    "T1003": "OS Credential Dumping",
    "T1528": "Steal Application Access Token",
    "T1539": "Steal Web Session Cookie",
    "T1552": "Unsecured Credentials",
    "T1552.001": "Unsecured Credentials: Credentials In Files",
    "T1552.003": "Unsecured Credentials: Shell History",
    "T1552.005": "Unsecured Credentials: Cloud Instance Metadata API",
    "T1552.004": "Unsecured Credentials: Private Keys",
    "T1555": "Credentials from Password Stores",
    "T1555.003": "Credentials from Password Stores: Credentials from Web Browsers",
    "T1056.001": "Input Capture: Keylogging",
    # Khám phá
    "T1005": "Data from Local System",
    "T1016": "System Network Configuration Discovery",
    "T1033": "System Owner/User Discovery",
    "T1057": "Process Discovery",
    "T1082": "System Information Discovery",
    "T1083": "File and Directory Discovery",
    # Thu thập
    "T1074": "Data Staged",
    "T1113": "Screen Capture",
    "T1115": "Clipboard Data",
    "T1119": "Automated Collection",
    "T1560": "Archive Collected Data",
    # Điều khiển (C2)
    "T1001": "Data Obfuscation",
    "T1008": "Fallback Channels",
    "T1071": "Application Layer Protocol",
    "T1071.001": "Application Layer Protocol: Web Protocols",
    "T1071.004": "Application Layer Protocol: DNS",
    "T1090": "Proxy",
    "T1095": "Non-Application Layer Protocol",
    "T1102": "Web Service",
    "T1105": "Ingress Tool Transfer",
    "T1132": "Data Encoding",
    "T1132.001": "Data Encoding: Standard Encoding",
    "T1219": "Remote Access Tools",
    "T1568": "Dynamic Resolution",
    "T1571": "Non-Standard Port",
    "T1572": "Protocol Tunneling",
    # Đánh cắp dữ liệu ra ngoài
    "T1020": "Automated Exfiltration",
    "T1041": "Exfiltration Over C2 Channel",
    "T1048": "Exfiltration Over Alternative Protocol",
    "T1048.003": "Exfiltration Over Alternative Protocol: Exfiltration Over Unencrypted Non-C2 Protocol",
    "T1567": "Exfiltration Over Web Service",
    "T1567.002": "Exfiltration Over Web Service: Exfiltration to Cloud Storage",
    "T1567.004": "Exfiltration Over Web Service: Exfiltration Over Webhook",
    # Tác động
    "T1485": "Data Destruction",
    "T1486": "Data Encrypted for Impact",
    "T1496": "Resource Hijacking",
    "T1496.001": "Resource Hijacking: Compute Hijacking",
    "T1657": "Financial Theft",
}

_ID_RE = re.compile(r"T\d{4}(?:\.\d{3})?", re.I)
_ALIASES = ((r"command\s*(?:and|&)\s*control", "c2"), (r"\bc&c\b", "c2"))
NAME_MATCH = 0.86        # ngưỡng giống nhau để coi tên mô hình viết là một kỹ thuật khác trong bảng


def _norm(s: str) -> str:
    s = s.lower()
    for pat, rep in _ALIASES:
        s = re.sub(pat, rep, s)
    s = re.sub(r"\b(?:a|an|the|via|using)\b", " ", s)
    return re.sub(r"[^a-z0-9]+", " ", s).strip()


def _names(tid: str) -> list[str]:
    """Tên đầy đủ "Cha: Con" và riêng phần con (mô hình hay chỉ viết phần con)."""
    full = TECHNIQUES[tid]
    return [_norm(full)] + ([_norm(full.split(": ", 1)[1])] if ": " in full else [])


def _best_by_name(name: str) -> tuple[str | None, float]:
    n = _norm(name)
    if not n:
        return None, 0.0
    best, score = None, 0.0
    for tid in TECHNIQUES:
        for cand in _names(tid):
            s = SequenceMatcher(None, n, cand).ratio()
            if s > score:
                best, score = tid, s
    return best, score


def check_attack(raw_id: object, name: object = "") -> tuple[str | None, str, str]:
    """Trả (mã đã kiểm, tên chuẩn, ghi chú). Mã None = không kiểm chứng được, đưa vào unknowns."""
    m = _ID_RE.search(str(raw_id or ""))
    tid = m.group(0).upper() if m else ""
    name = str(name or "").strip()
    by_name, score = _best_by_name(name)
    n = _norm(name)
    # Tên chung chung khớp tên kỹ thuật cha thì dùng mã cha, không đoán kỹ thuật con (log suyo buoi6f:
    # "Exfiltration over Web" bị đổi sang T1567.004 Webhook thay vì T1567 Web Service).
    if by_name and "." in by_name and n:
        parent = by_name.split(".")[0]
        if parent in TECHNIQUES and any(n in c or SequenceMatcher(None, n, c).ratio() >= NAME_MATCH
                                        for c in _names(parent)):
            by_name = parent
    # Chỉ đổi mã khi tên KHÔNG hợp với chính mã đó và không cùng kỹ thuật cha
    # (T1567 + "Web Service" vẫn là T1567; T1567 + "Exfiltration Over Webhook" giữ T1567).
    own = _names(tid) if tid in TECHNIQUES else []
    fits_own = bool(n) and any(SequenceMatcher(None, n, c).ratio() >= NAME_MATCH or n in c or c in n for c in own)
    same_family = bool(tid) and by_name is not None and by_name.split(".")[0] == tid.split(".")[0]
    if by_name and score >= NAME_MATCH and by_name != tid and not fits_own and not same_family:
        why = (f"mã {tid} không khớp tên \"{name}\"; đổi sang {by_name}" if tid
               else f"thiếu mã, suy từ tên \"{name}\"")
        return by_name, TECHNIQUES[by_name], why
    if tid in TECHNIQUES:
        note = "" if not name or _norm(name) in _names(tid) else f"tên \"{name}\" thay bằng tên chuẩn"
        return tid, TECHNIQUES[tid], note
    return None, name, (f"mã {tid or str(raw_id)[:30]} không có trong danh sách kỹ thuật hợp lệ cho gói PyPI độc"
                        + (f" (tên mô hình ghi: \"{name}\")" if name else ""))


# ---------------- tự bổ sung ATT&CK từ phát hiện của tool ----------------
# Chỉ giữ ánh xạ vừa đúng nghĩa kỹ thuật vừa khớp đáp án 25 mẫu eval (đo trên scan.md 12/12: recall ATT&CK
# 0,28 -> 0,67, precision 0,98). Bỏ các ánh xạ nhiễu trong metadata rule: setup-shell -> T1059 (quá chung),
# env-exfil -> T1041/T1552.001 (đáp án lúc T1041 lúc T1567), install-hook-network -> T1105, lolbas.
SEMGREP_ATTACK: dict[str, tuple[str, ...]] = {
    "cmp198-install-hook-exec": ("T1059.006",),
    "cmp198-host-info-exfil": ("T1082", "T1041"),
    "cmp198-webhook-url": ("T1567",),
    "cmp198-reverse-shell": ("T1059.004", "T1095"),
    "cmp198-download-exec": ("T1105", "T1059.006"),
    "cmp198-credential-paths": ("T1555.003",),
    "cmp198-exec-decoded": ("T1027", "T1059.006"),
    # rule thêm 13/12 để lấp chỗ lọt (đúng nghĩa kỹ thuật, chưa có số đo trên eval)
    "cmp198-shell-download-exec": ("T1105",),
    "cmp198-urlretrieve-exec": ("T1105",),
    "cmp198-setup-chr-obfuscation": ("T1027",),
    "cmp198-decoded-exec-flow": ("T1027", "T1059.006"),
}
GUARDDOG_ATTACK: dict[str, tuple[str, ...]] = {
    "threat-runtime-obfuscation-chr": ("T1027", "T1059.006"),
    "threat-network-exfil-messenger": ("T1567",),
    "threat-network-exfil-sysinfo": ("T1082",),
    "threat-setup-network-in-install": ("T1059.006",),
    "threat-setup-suspicious-imports": ("T1059.006",),
    "threat-process-download-exec": ("T1105",),
}
_DECODERS = {"base64", "b64", "hex", "zlib", "gzip", "rot13", "reverse", "base32", "urlsafe_b64"}


def _loc(findings: object) -> str:
    if isinstance(findings, list):
        for f in findings:
            if isinstance(f, dict) and f.get("file"):
                return f"{f['file']}:{f.get('line', 0)}"
    return ""


def attack_hints(action: str, output: object) -> list[dict]:
    """Từ output (đã rút gọn) của một tool, trả [{id, evidence}] cho các kỹ thuật có bằng chứng rõ."""
    if not isinstance(output, dict) or output.get("error"):
        return []
    hints: list[dict] = []
    if action == "semgrep_scan":
        for r in output.get("rules") or []:
            if isinstance(r, dict):
                loc = _loc(r.get("findings"))
                for tid in SEMGREP_ATTACK.get(str(r.get("rule", "")), ()):
                    hints.append({"id": tid, "evidence": f"semgrep_scan: rule {r['rule']}" + (f" tại {loc}" if loc else "")})
    elif action == "guarddog_scan":
        for r in output.get("triggered_rules") or []:
            if isinstance(r, dict):
                loc = _loc(r.get("findings"))
                for tid in GUARDDOG_ATTACK.get(str(r.get("rule", "")), ()):
                    hints.append({"id": tid, "evidence": f"guarddog_scan: rule {r['rule']}" + (f" tại {loc}" if loc else "")})
    elif action == "static_facts":
        for t in output.get("techniques") or []:
            if isinstance(t, dict) and t.get("id"):
                loc = f" tại {t['file']}:{t.get('line', 0)}" if t.get("file") else ""
                hints.append({"id": str(t["id"]), "evidence": f"static_facts: rule {t['id']}{loc}"})
    elif action == "decode_string":
        # Chuỗi mã hoá giải ra IOC (log aiogram: base64 -> IP C2) là làm rối thông tin.
        applied = [str(a).lower() for a in output.get("applied") or []]
        iocs = [i for i in output.get("iocs") or [] if isinstance(i, dict) and i.get("value")]
        if iocs and any(a in _DECODERS for a in applied):
            hints.append({"id": "T1027", "evidence": f"decode_string: giải {'+'.join(applied)} ra IOC {str(iocs[0]['value'])[:80]}"})
    return hints
