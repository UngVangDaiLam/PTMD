rule CMP198_PyPI_stealer
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "5fcf645b1422605e53bbacac04c75aa5080e56a73e42eef3a500f2375cb98a89"
        package = "test23414234234==0.6"
        behavior = "stealer"
    strings:
        $ioc0 = "l180207f06c67827dbf128be088e2.exe" ascii wide nocase
        $ioc0_b64 = "l180207f06c67827dbf128be088e2.exe" base64
        $code0 = "ZW1wZmlsZSBhcyB0CnA9by5wYXRoLmpvaW4odC5nZXR0ZW1w" ascii
        $code1 = "dXgnClQ9cHJpbnQKUz1yYW5nZQpSPWZpbHRlcgpEPVRydWUK" ascii
        $near0 = "exec(b64decode('CmltcG9ydCBvcyBhcyBvCmltcG9ydCB0ZW1wZmlsZSBhcyB0" ascii
        $near1 = "if name == 'nt':" ascii
        $near2 = "if 'sdist' not in argv:" ascii
        $near3 = "exec(b64decode('Vz0ndXRmLTgnClY9J0dFVCcKVT0nbGludXgnClQ9cHJpbnQK" ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or any of ($code*) or 4 of ($near*))
}
