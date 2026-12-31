rule CMP198_PyPI_stealer
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "2092780e46e714033aa399b1821dd26ffba96ad2a801b0c756289b4c2404379f"
        package = "veriftest1asdl==1"
        behavior = "stealer"
    strings:
        $ioc0 = "https://webhook.site/bed8144a-900b-498a-a451-1b14dc19fb39" ascii wide nocase
        $ioc0_b64 = "https://webhook.site/bed8144a-900b-498a-a451-1b14dc19fb39" base64
        $code0 = "os.system(\"access_token=$(curl -H 'Metadata-Flavor: Google' 'htt" ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or any of ($code*))
}
