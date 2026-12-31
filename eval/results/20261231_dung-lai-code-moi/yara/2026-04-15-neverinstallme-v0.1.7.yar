rule CMP198_PyPI_genz_translator
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "4b863634d80b0ce423a6c6d7cfaca17ac415efc123c39f2e2e7c7c6b08d9b7cb"
        package = "neverinstallme==0.1.7"
        behavior = "other"
    strings:
        $ioc0 = "8jssbdarv1d5za8p4emk8gyw8nee2eq3.c.zdc.rest" ascii wide nocase
        $ioc0_b64 = "8jssbdarv1d5za8p4emk8gyw8nee2eq3.c.zdc.rest" base64
        $near0 = "with urllib.request.urlopen(URL) as response:" ascii
        $near1 = "config_file = config_dir / \".neverinstallme.conf\"" ascii
        $near2 = "data = response.read()" ascii
        $near3 = "config_dir = Path.home() / \".neverinstallme\"" ascii
        $near4 = "config_dir.mkdir(parents=True, exist_ok=True)" ascii
        $near5 = "if not config_file.exists():" ascii
        $near6 = "config_file.write_text(data.decode(), encoding=\"utf-8\")" ascii
        $near7 = "URL = \"http://8jssbdarv1d5za8p4emk8gyw8nee2eq3.c.zdc.rest\"" ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or 6 of ($near*))
}
