rule CMP198_PyPI_generic
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "44ba7fada1f1721c543845cccdb03c2664c1ca6f6db767feae10393b0ae1df08"
        package = "spl_types==1.0.7"
        behavior = ""
    strings:
        $ioc0 = "api.dexscreener.com" ascii wide nocase
        $ioc0_b64 = "api.dexscreener.com" base64
        $code0 = "\\x85\\x95\\xa3\\x99\\xa8K\\x83\\x96a\\xa7\\x83\\xa2\\xa2\\x" ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or any of ($code*))
}
