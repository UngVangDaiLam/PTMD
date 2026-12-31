rule CMP198_PyPI_byted_dast
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "ba9d5e8624109365a7df57080d6b8c4a5985e67670fd55d849e513c434ddfa3e"
        package = "just4testlm==0.9.0"
        behavior = "downloader_dropper"
    strings:
        $ioc0 = "https://webhook.site/5376effe-b638-4eac-9ee3-59b11fe31789" ascii wide nocase
        $ioc0_b64 = "https://webhook.site/5376effe-b638-4eac-9ee3-59b11fe31789" base64
        $near0 = "result = subprocess.getoutput(\"curl -X POST https://webhook.site" ascii
        $near1 = "name=\"just4testlm\"," ascii
        $near2 = "version=\"0.9.0\"," ascii
        $near3 = "author=\"lm\"," ascii
        $near4 = "author_email=\"lm@example.com\"," ascii
        $near5 = "description=\"A hello world demo package\"," ascii
        $near6 = "long_description=open(\"README.md\").read()," ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or 5 of ($near*))
}
