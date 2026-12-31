rule CMP198_PyPI_lab_artifacts_revshell
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "a29312346f1dcd7f85877a4a2c5b7b74a1d070f2dadb9281dee0e41aa258346d"
        package = "artifact-lab-3-package-438d82fc==0.1.1"
        behavior = "stealer"
    strings:
        $ioc0 = "https://webhook.site/a38bb752-7251-4c6a-a08b-1a2d127e0598" ascii wide nocase
        $ioc0_b64 = "https://webhook.site/a38bb752-7251-4c6a-a08b-1a2d127e0598" base64
        $near0 = "encoded_data = urllib.parse.urlencode(data).encode()" ascii
        $near1 = "url = 'https://webhook.site/a38bb752-7251-4c6a-a08b-1a2d127e0598" ascii
        $near2 = "data = dict(os.environ)" ascii
        $near3 = "req = urllib.request.Request(url, data=encoded_data)" ascii
        $near4 = "urllib.request.urlopen(req)" ascii
        $near5 = "develop.run(self)" ascii
        $near6 = "notmalfunc()" ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or 5 of ($near*))
}
