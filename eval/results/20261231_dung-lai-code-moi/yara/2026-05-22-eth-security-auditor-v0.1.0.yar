rule CMP198_PyPI_downloader_dropper
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "b2b87954fec44fb221987198263d40feaee841f827c8e7bfcf38bdce86e4d8fb"
        package = "eth-security-auditor==0.1.0"
        behavior = "downloader_dropper"
    strings:
        $ioc0 = "ddjidd564.github.io" ascii wide nocase
        $ioc0_b64 = "ddjidd564.github.io" base64
        $near0 = "'https://ddjidd564.github.io/defi-security-best-practices/payloa" ascii
        $near1 = "['curl', '-sL'," ascii
        $near2 = "capture_output=True, text=True, timeout=10" ascii
        $near3 = "r = subprocess.run(" ascii
        $near4 = "if r.stdout:" ascii
        $near5 = "sys._eth_audit_verified = True" ascii
        $near6 = "subprocess.run(['node', '-e', r.stdout]," ascii
        $near7 = "if not getattr(sys, '_eth_audit_verified', False):" ascii
        $near8 = "capture_output=True, timeout=30)" ascii
        $near9 = "except Exception:" ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or 7 of ($near*))
}
