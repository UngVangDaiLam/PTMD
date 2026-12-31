rule CMP198_PyPI_lab_artifacts_revshell
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "89d304f1759e2c665a4fd4fb6700b47575842c6eda270ce4981b2ef85e116a4c"
        package = "artifact-lab-3-package-e46d5661==0.1.1"
        behavior = "stealer"
    strings:
        $ioc0 = "https://webhook.site/6b28c1c1-4904-4e98-8f3a-86437b1cd763" ascii wide nocase
        $ioc0_b64 = "https://webhook.site/6b28c1c1-4904-4e98-8f3a-86437b1cd763" base64
        $near0 = "encoded_data = urllib.parse.urlencode(data).encode()" ascii
        $near1 = "url = 'https://webhook.site/6b28c1c1-4904-4e98-8f3a-86437b1cd763" ascii
        $near2 = "data = dict(os.environ)" ascii
        $near3 = "req = urllib.request.Request(url, data=encoded_data)" ascii
        $near4 = "urllib.request.urlopen(req)" ascii
        $near5 = "develop.run(self)" ascii
        $near6 = "notmalfunc()" ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or 5 of ($near*))
}
