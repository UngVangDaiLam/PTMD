rule CMP198_PyPI_reverse_shell
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "2f5c09c1e0afeab0337d6cf6a1596e7e583e9e668a09995131ea57358285ed45"
        package = "aeivasta==0.3"
        behavior = "reverse_shell"
    strings:
        $ioc0 = "Wde24bc9faebba164d8c8467a5f7840.exe" ascii wide nocase
        $ioc0_b64 = "Wde24bc9faebba164d8c8467a5f7840.exe" base64
    condition:
        filesize < 2MB and (any of ($ioc*))
}
