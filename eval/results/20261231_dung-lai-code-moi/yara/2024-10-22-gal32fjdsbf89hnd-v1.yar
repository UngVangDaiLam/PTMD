rule CMP198_PyPI_downloader_dropper
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "f6f31eee7e91e76fd9fbb2fe1ae53919fd4e083fb787b5bc97e2645af13c5ae7"
        package = "gal32fjdsbf89hnd==1"
        behavior = "downloader_dropper"
    strings:
        $ioc0 = "https://webhook.site/48961bc9-ec95-4b8c-9e4b-45c14aa3e70a" ascii wide nocase
        $ioc0_b64 = "https://webhook.site/48961bc9-ec95-4b8c-9e4b-45c14aa3e70a" base64
    condition:
        filesize < 2MB and (any of ($ioc*))
}
