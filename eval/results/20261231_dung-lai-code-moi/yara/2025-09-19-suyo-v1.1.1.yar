rule CMP198_PyPI_suyo_stealer
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "8a553f1ac31f3cd00e9cc94a2d7bef83ce2e6d33851f4b987421bd2bfb07bb98"
        package = "suyo==1.1.1"
        behavior = "stealer"
    strings:
        $ioc0 = "https://discord.com/api/webhooks/DA_CHE_WEBHOOK_DISCORD_5" ascii wide nocase
        $ioc0_b64 = "https://discord.com/api/webhooks/DA_CHE_WEBHOOK_DISCORD_5" base64
        $near0 = "\"https://discord.com/api/webhooks/DA_CHE_WEBHOOK_DISCORD_8" ascii
        $near1 = "\"SUYO_WEBHOOK\"," ascii
        $near2 = "webhook_url = os.environ.get(" ascii
        $near3 = "\"title\": \"Test Embed - Suyo\"," ascii
        $near4 = "\"description\": \"This is a test embed sent by suyo.init().\"," ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or 4 of ($near*))
}
