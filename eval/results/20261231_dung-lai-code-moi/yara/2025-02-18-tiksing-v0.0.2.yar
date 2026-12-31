rule CMP198_PyPI_downloader_dropper
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "1ae42009ca55c48eaaf6f61faad13ba75b63b0be7794f238a8a8411b6ce0e1fb"
        package = "tiksing==0.0.2"
        behavior = "downloader_dropper"
    strings:
        $ioc0 = "kuruptd.ink" ascii wide nocase
        $ioc0_b64 = "kuruptd.ink" base64
        $ioc1 = "downloaded_python.exe" ascii wide nocase
        $ioc1_b64 = "downloaded_python.exe" base64
    condition:
        filesize < 2MB and (any of ($ioc*))
}
