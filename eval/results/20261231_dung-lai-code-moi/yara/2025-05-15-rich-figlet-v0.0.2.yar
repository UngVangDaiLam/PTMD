rule CMP198_PyPI_other
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "5bd90ceff5a37f89144b3deb79dd03803cdb5494c2a4413e6f96dac74a4dec07"
        package = "rich-figlet==0.0.2"
        behavior = "other"
    strings:
        $ioc0 = "185.254.198.245" ascii wide nocase
        $ioc0_b64 = "185.254.198.245" base64
        $ioc1 = "download-update.sh" ascii wide nocase
        $ioc1_b64 = "download-update.sh" base64
    condition:
        filesize < 2MB and (any of ($ioc*))
}
