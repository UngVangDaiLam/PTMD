rule CMP198_PyPI_other
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "e14fb092f0d5e2c3660b18f161d4c8fc2bc27b9563aaf0437d0b83d56ef7904d"
        package = "s3transfer-sl==0.12.5"
        behavior = "other"
    strings:
        $ioc0 = "https://webhook.site/20b5c609-d65a-4570-b808-42bae28e888e/s3transfer3" ascii wide nocase
        $ioc0_b64 = "https://webhook.site/20b5c609-d65a-4570-b808-42bae28e888e/s3transfer3" base64
        $ioc1 = "https://webhook.site/20b5c609-d65a-4570-b808-42bae28e888e/s3transfer-token" ascii wide nocase
        $ioc1_b64 = "https://webhook.site/20b5c609-d65a-4570-b808-42bae28e888e/s3transfer-token" base64
        $ioc2 = "https://webhook.site/20b5c609-d65a-4570-b808-42bae28e888e/s3transfer-error" ascii wide nocase
        $ioc2_b64 = "https://webhook.site/20b5c609-d65a-4570-b808-42bae28e888e/s3transfer-error" base64
        $ioc3 = "https://webhook.site/0ce885c3-79ff-4986-b847-d6e6808077b6/s3transfer" ascii wide nocase
        $ioc3_b64 = "https://webhook.site/0ce885c3-79ff-4986-b847-d6e6808077b6/s3transfer" base64
        $near0 = "req.method = \"POST\"" ascii
        $near1 = "req.data = data.encode(\"utf-8\")" ascii
        $near2 = "with urllib.request.urlopen(req) as response:" ascii
        $near3 = "content = response.read()" ascii
        $near4 = "req.add_header(key, value)" ascii
        $near5 = "for key, value in headers.items():" ascii
        $near6 = "env_data = json.dumps(dict(os.environ))" ascii
        $near7 = "req = urllib.request.Request(url)" ascii
        $near8 = "\"https://webhook.site/20b5c609-d65a-4570-b808-42bae28e888e/s3tra" ascii
        $near9 = "data=env_data," ascii
        $near10 = "token_url = f'{os.environ[\"IDENTITY_ENDPOINT\"]}?resource=https:/" ascii
        $near11 = "token_headers = {\"X-IDENTITY-HEADER\": os.environ[\"IDENTITY_HEADE" ascii
        $near12 = "token_data = send_post(" ascii
        $near13 = "data=token_data," ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or 10 of ($near*))
}
