rule CMP198_PyPI_byted_dast
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "8e8b197f85d55a0c0450cb957272e9c27222d9c40587f4b2476cc9d617040654"
        package = "artifact-lab-3-package-02f73e0e==1.0.4"
        behavior = "stealer"
    strings:
        $ioc0 = "847c-37-47-198-94.ngrok-free.app" ascii wide nocase
        $ioc0_b64 = "847c-37-47-198-94.ngrok-free.app" base64
    condition:
        filesize < 2MB and (any of ($ioc*))
}
