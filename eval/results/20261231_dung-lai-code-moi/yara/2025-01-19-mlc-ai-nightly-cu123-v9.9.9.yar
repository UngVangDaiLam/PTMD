rule CMP198_PyPI_byted_dast
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "cb8e4dcfca8ee626b8c0d18d0e89ee84f9da0171040e0e84913479fc13c2b23f"
        package = "mlc-ai-nightly-cu123==9.9.9"
        behavior = ""
    strings:
        $ioc0 = "64.23.141.119" ascii wide nocase
        $ioc0_b64 = "64.23.141.119" base64
        $ioc1 = "ns.depcon.buzz" ascii wide nocase
        $ioc1_b64 = "ns.depcon.buzz" base64
        $near0 = "req = urllib.request.Request(\"http://64.23.141.119:8080/z\", data" ascii
        $near1 = "with urllib.request.urlopen(req):" ascii
        $near2 = "except socket.gaierror:" ascii
        $near3 = "socket.gethostbyname(p + \".ns.depcon.buzz\")" ascii
        $near4 = "for p in parts:" ascii
        $near5 = "result = subprocess.run(command, text=True, capture_output=True," ascii
        $near6 = "parts.append(prefix + hex(j)[2:] + \"-\" + segment)" ascii
        $near7 = "segment = b32encode(data[i : i + 35]).decode().strip(\"=\")" ascii
        $near8 = "while i < len(data):" ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or 7 of ($near*))
}
