rule CMP198_PyPI_stealer
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "e61ee6fb33c946a3bf4be1781fc4b3213984cd259c152b0d25f7d52034d46e92"
        package = "RobloxAPIACCESS==0.0.2"
        behavior = "stealer"
    strings:
        $ioc0 = "https://discord.com/api/webhooks/DA_CHE_WEBHOOK_DISCORD_1" ascii wide nocase
        $ioc0_b64 = "https://discord.com/api/webhooks/DA_CHE_WEBHOOK_DISCORD_1" base64
    condition:
        filesize < 2MB and (any of ($ioc*))
}
