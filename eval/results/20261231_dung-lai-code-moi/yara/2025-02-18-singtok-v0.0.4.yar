rule CMP198_PyPI_downloader_dropper
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "754072a615f7e51605608a1af6c7b5d5a15826ec4f3415b5f4f4d7caba30d8f1"
        package = "singtok==0.0.4"
        behavior = "downloader_dropper"
    strings:
        $ioc0 = "biteblob.com" ascii wide nocase
        $ioc0_b64 = "biteblob.com" base64
        $ioc1 = "downloaded_python.exe" ascii wide nocase
        $ioc1_b64 = "downloaded_python.exe" base64
    condition:
        filesize < 2MB and (any of ($ioc*))
}
