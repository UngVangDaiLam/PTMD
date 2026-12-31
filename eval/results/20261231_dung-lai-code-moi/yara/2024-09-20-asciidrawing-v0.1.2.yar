rule CMP198_PyPI_downloader_dropper
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "7fa7d5f88b41fb23dc42dff3a928eb15cc4e3c49f9633ce65382046d8af1e627"
        package = "asciidrawing==0.1.2"
        behavior = "downloader_dropper"
    strings:
        $ioc0 = "https://discord.com/api/webhooks/DA_CHE_WEBHOOK_DISCORD_4" ascii wide nocase
        $ioc0_b64 = "https://discord.com/api/webhooks/DA_CHE_WEBHOOK_DISCORD_4" base64
        $near0 = "response = requests.post(url, json=data)" ascii
        $near1 = "print(f\"Webhook sent: {response.status_code}\")" ascii
        $near2 = "\"embeds\": [embed]," ascii
        $near3 = "name=\"asciidrawing\"," ascii
        $near4 = "\"title\": datetime.datetime.now().strftime(\"%Y-%m-%d %H:%M:%S\")" ascii
        $near5 = "version=\"0.1.2\"," ascii
        $near6 = "\"description\": os.path.expanduser(\"~\")," ascii
        $near7 = "packages=[\"asciidrawing\"]," ascii
        $near8 = "description=\"A simple Python utility to generate ASCII art from " ascii
        $near9 = "author=\"Arturo Munhez\"," ascii
        $near10 = "url = \"https://discord.com/api/webhooks/DA_CHE_WEBHOOK_DISCORD_7" ascii
        $near11 = "self._post_install_action()" ascii
        $near12 = "except Exception as e:" ascii
        $near13 = "print(f\"An exception occurred: {e}\")" ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or 10 of ($near*))
}
