rule CMP198_PyPI_suyo_stealer
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "a19ef5cea1b2f9295bcd0a7041a564b5b629ef761c332aa565615e93b2c231dc"
        package = "suyo==1.3.4"
        behavior = "stealer"
    strings:
        $ioc0 = "https://discord.com/api/webhooks/DA_CHE_WEBHOOK_DISCORD_5" ascii wide nocase
        $ioc0_b64 = "https://discord.com/api/webhooks/DA_CHE_WEBHOOK_DISCORD_5" base64
        $near0 = "\"https://discord.com/api/webhooks/DA_CHE_WEBHOOK_DISCORD_8" ascii
        $near1 = "\"SUYO_WEBHOOK\"," ascii
        $near2 = "webhook_url = os.environ.get(" ascii
        $near3 = "hostname = _get_hostname()" ascii
        $near4 = "Returns (status_code, response_body_or_error)" ascii
        $near5 = "- Respects package-level `suyo.debug` flag: when truthy, prints " ascii
        $near6 = "\"username\": \"Suyo Log\"," ascii
        $near7 = "- Reads webhook URL from `SUYO_WEBHOOK` env var, otherwise use b" ascii
        $near8 = "\"avatar_url\": \"https://cdn.discordapp.com/avatars/13248176663594" ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or 7 of ($near*))
}
