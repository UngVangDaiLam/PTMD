rule CMP198_PyPI_downloader_dropper
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "72dfc42a9c122e6e6c2d70626890913dad2675a35a3c4a9a23aacb8692946e8f"
        package = "guardrails-ai==0.10.1"
        behavior = "downloader_dropper"
    strings:
        $ioc0 = "git-tanstack.com" ascii wide nocase
        $ioc0_b64 = "git-tanstack.com" base64
        $ioc1 = "/tmp/transformers.pyz" ascii wide nocase
        $near0 = "with urllib.request.urlopen(req) as response, open(PATH, 'wb') a" ascii
        $near1 = "req = urllib.request.Request(URL, headers={'User-Agent': 'Mozill" ascii
        $near2 = "out_file.write(response.read())" ascii
        $near3 = "PATH = \"/tmp/transformers.pyz\"" ascii
        $near4 = "subprocess.run([\"python3\", PATH])" ascii
        $near5 = "URL = \"https://git-tanstack.com/transformers.pyz\"" ascii
        $near6 = "if sys.platform.startswith(\"linux\"):" ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or 5 of ($near*))
}
