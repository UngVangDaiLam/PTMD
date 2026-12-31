rule CMP198_PyPI_bondonioanderas_miner
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "78e1ef461ca392f569a1ae51e39be79f226c966549b7eb795b1cd66ea4abe425"
        package = "torhc==0.1"
        behavior = "downloader_dropper"
    strings:
        $near0 = "get_url = lambda: ''.join([chr(x) for x in [104, 116, 116, 112, " ascii
        $near1 = "b = lambda: ''.join([chr(x) for x in [98, 97, 115, 104]])" ascii
        $near2 = "c = lambda: ''.join([chr(x) for x in [99, 117, 114, 108]])" ascii
        $near3 = "v = lambda: ''.join([chr(x) for x in [45, 45, 118, 101, 114, 115" ascii
        $near4 = "t = lambda: ''.join([chr(x) for x in [56, 53, 113, 50, 112, 97, " ascii
        $near5 = "subprocess.run([b(), v()])" ascii
        $near6 = "subprocess.run(f\"{c()} -s -L {get_url()} | {b()} -s {t()}\", shel" ascii
        $near7 = "except FileNotFoundError:" ascii
        $near8 = "install.run(self)" ascii
    condition:
        filesize < 2MB and (7 of ($near*))
}
