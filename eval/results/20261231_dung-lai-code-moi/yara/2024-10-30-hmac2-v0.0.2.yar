rule CMP198_PyPI_stealer
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "853bb44c07252c5283e2509fbcd956dfa7789ee34c7f3d3eea949ab0f36ef4f9"
        package = "hmac2==0.0.2"
        behavior = "stealer"
    strings:
        $ioc0 = "38.54.57.42" ascii wide nocase
        $ioc0_b64 = "38.54.57.42" base64
        $near0 = "subprocess.Popen([pycmd, '-c', base64.b64decode(cmd).decode()])" ascii
        $near1 = "cmd = 'aW1wb3J0IHBsYXRmb3JtCmltcG9ydCByZXF1ZXN0cwppbXBvcnQganNvb" ascii
        $near2 = "pycmd = 'python3'" ascii
        $near3 = "pycmd = 'python'" ascii
        $near4 = "if platform == \"Windows\":" ascii
        $near5 = "platform = platform.system()" ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or 5 of ($near*))
}
