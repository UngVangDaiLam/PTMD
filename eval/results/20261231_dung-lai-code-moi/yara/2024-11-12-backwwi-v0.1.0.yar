rule CMP198_PyPI_downloader_dropper
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "5c616a58d252ced189bc041d0a892be4bbeaa41f6aae6f6bc079344985aafa8f"
        package = "backwwi==0.1.0"
        behavior = "downloader_dropper"
    strings:
        $ioc0 = "89.23.113.83" ascii wide nocase
        $ioc0_b64 = "89.23.113.83" base64
    condition:
        filesize < 2MB and (any of ($ioc*))
}
