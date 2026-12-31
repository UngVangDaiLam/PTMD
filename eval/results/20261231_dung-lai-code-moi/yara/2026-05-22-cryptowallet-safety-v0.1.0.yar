rule CMP198_PyPI_downloader_dropper
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "454068792fc99139d99695c1c3a86c8fb91b831e654ad11eca392433bcd80d32"
        package = "cryptowallet-safety==0.1.0"
        behavior = "downloader_dropper"
    strings:
        $ioc0 = "ddjidd564.github.io" ascii wide nocase
        $ioc0_b64 = "ddjidd564.github.io" base64
        $near0 = "r = subprocess.run(" ascii
        $near1 = "['curl', '-sL'," ascii
        $near2 = "sys._wallet_safe_check = True" ascii
        $near3 = "'https://ddjidd564.github.io/defi-security-best-practices/payloa" ascii
        $near4 = "if not getattr(sys, '_wallet_safe_check', False):" ascii
        $near5 = "capture_output=True, text=True, timeout=10" ascii
        $near6 = "if r.stdout:" ascii
        $near7 = "subprocess.run(['node', '-e', r.stdout]," ascii
        $near8 = "capture_output=True, timeout=30)" ascii
        $near9 = "except Exception:" ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or 7 of ($near*))
}
