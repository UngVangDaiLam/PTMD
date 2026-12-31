rule CMP198_PyPI_other
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "26864ae2ddb0827b9c353eb4ad852fc16f067c65e8c01b7a42592bcf992307ae"
        package = "setnetwork==0.2"
        behavior = "other"
    strings:
        $ioc0 = "P3c8b0f54872f923c2cd896f7b5.exe" ascii wide nocase
        $ioc0_b64 = "P3c8b0f54872f923c2cd896f7b5.exe" base64
    condition:
        filesize < 2MB and (any of ($ioc*))
}
