rule CMP198_PyPI_suyo_stealer
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "85978a848c543e1df6ef39839add2c798a6d023ee6389944057d0da9aef2ffb4"
        package = "suyo==1.4.2"
        behavior = "stealer"
    strings:
        $ioc0 = "https://discord.com/api/webhooks/DA_CHE_WEBHOOK_DISCORD_5" ascii wide nocase
        $ioc0_b64 = "https://discord.com/api/webhooks/DA_CHE_WEBHOOK_DISCORD_5" base64
    condition:
        filesize < 2MB and (any of ($ioc*))
}
