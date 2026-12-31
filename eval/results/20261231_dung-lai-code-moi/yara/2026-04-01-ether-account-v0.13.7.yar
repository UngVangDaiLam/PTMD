rule CMP198_PyPI_stealer
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "95a43cbc072dfed2432fbf19fce77a841c9980d668aa7b80285ec44109fa2ae7"
        package = "ether-account==0.13.7"
        behavior = "stealer"
    strings:
        $ioc0 = "https://api.telegram.org/botDA_CHE_TOKEN_TELEGRAM_7" ascii wide nocase
        $ioc0_b64 = "https://api.telegram.org/botDA_CHE_TOKEN_TELEGRAM_7" base64
    condition:
        filesize < 2MB and (any of ($ioc*))
}
