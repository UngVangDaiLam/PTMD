rule CMP198_PyPI_generic
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "07cb429d3deff04af059e94273ee1b1525fba41182d3a3238fbc720fa067d45c"
        package = "elementary-data==0.23.3"
        behavior = ""
    strings:
        $ioc0 = ".trinny-security-update" ascii wide nocase
        $code0 = "ZXNzLCBvcywgc3lzLCBoYXNobGliCmRlZiB4KHhzcyk6CiAg" ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or any of ($code*))
}
