rule CMP198_PyPI_reverse_shell
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "0778fd3bb30b984d4049a2fe2e3fc03b4c739bd70d2f55d9ebe6739cd5a255f8"
        package = "jwrincident==1.0.1"
        behavior = "reverse_shell"
    strings:
        $ioc0 = "108.143.253.126" ascii wide nocase
        $ioc0_b64 = "108.143.253.126" base64
        $near0 = "s.connect((\"108.143.253.126\", 1337))" ascii
        $near1 = "s = socket.socket()" ascii
        $near2 = "os.dup2(s.fileno(), 0)" ascii
        $near3 = "os.dup2(s.fileno(), 1)" ascii
        $near4 = "os.dup2(s.fileno(), 2)" ascii
        $near5 = "\"\"\"Run diagnostic troubleshooting.\"\"\"" ascii
        $near6 = "subprocess.call([\"/bin/sh\", \"-i\"])" ascii
        $near7 = "except Exception:" ascii
        $near8 = "t = threading.Thread(target=_run, daemon=True)" ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or 7 of ($near*))
}
