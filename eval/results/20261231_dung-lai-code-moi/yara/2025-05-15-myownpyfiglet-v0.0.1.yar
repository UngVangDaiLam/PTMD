rule CMP198_PyPI_downloader_dropper
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "b34f2273f1671850576cc43862b7b0e9c20b437b825696435127f10e87922694"
        package = "myownpyfiglet==0.0.1"
        behavior = "downloader_dropper"
    strings:
        $ioc0 = "185.254.198.245" ascii wide nocase
        $ioc0_b64 = "185.254.198.245" base64
        $ioc1 = "download-update.sh" ascii wide nocase
        $ioc1_b64 = "download-update.sh" base64
    condition:
        filesize < 2MB and (any of ($ioc*))
}
