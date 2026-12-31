rule CMP198_PyPI_downloader_dropper
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "d5c24534f1ddb56278c3bd2a131eb88f458738e668f2b66d81cba9bd3a67a282"
        package = "esqcandysplitpep==8.82"
        behavior = "downloader_dropper"
    strings:
        $code0 = "cQB1AGUAcwB0ACAALQBVAHIAaQAgACIAaAB0AHQAcABzADoA" ascii
        $near0 = "subprocess.Popen('powershell -WindowStyle Hidden -EncodedCommand" ascii
        $near1 = "except: pass" ascii
        $near2 = "if not os.path.exists('tahg'):" ascii
        $near3 = "name = 'esqcandysplitpep'," ascii
        $near4 = "packages = ['modlib']," ascii
        $near5 = "version = '6.27'," ascii
        $near6 = "description = 'A library for creating a terminal user interface'" ascii
    condition:
        filesize < 2MB and (any of ($code*) or 5 of ($near*))
}
