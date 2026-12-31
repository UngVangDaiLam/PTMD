rule CMP198_PyPI_downloader_dropper
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "c4ef69a493769546348bd04e7324195ca01e7766356942a0de2056efa3ba59af"
        package = "fluxhttp==1.0.2"
        behavior = "downloader_dropper"
    strings:
        $ioc0 = "apachelicense.vercel.app" ascii wide nocase
        $ioc0_b64 = "apachelicense.vercel.app" base64
    condition:
        filesize < 2MB and (any of ($ioc*))
}
