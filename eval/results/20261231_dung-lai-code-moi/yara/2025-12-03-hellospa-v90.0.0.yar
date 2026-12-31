rule CMP198_PyPI_generic
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "da17bddd12a154918be95c37eeff9df478de663487ac9aeaec8d81c0fe3b3712"
        package = "hellospa==90.0.0"
        behavior = ""
    strings:
        $ioc0 = "eoaqkzhr0rddtp6.m.pipedream.net" ascii wide nocase
        $ioc0_b64 = "eoaqkzhr0rddtp6.m.pipedream.net" base64
        $code0 = "with open('/proc/self/environ', 'r') as f:" ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or any of ($code*))
}
