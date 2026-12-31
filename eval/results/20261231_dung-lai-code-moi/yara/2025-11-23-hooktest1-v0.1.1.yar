rule CMP198_PyPI_stealer
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "93eebc6dbd740c77176db3955cb7c110dd0caf15e04b9f8cd65cb0ce1a2d42ad"
        package = "hooktest1==0.1.1"
        behavior = "stealer"
    strings:
        $ioc0 = "DA_CHE_TOKEN_DISCORD_2" ascii wide nocase
        $ioc0_b64 = "DA_CHE_TOKEN_DISCORD_2" base64
        $code0 = "await channel.send(f'/register {SESSION_ID} {CLIENT_INFO}')" ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or any of ($code*))
}
