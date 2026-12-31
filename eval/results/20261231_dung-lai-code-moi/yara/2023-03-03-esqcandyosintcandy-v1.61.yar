rule CMP198_PyPI_downloader_dropper
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "b41b777bc8345686be264f75121f951c70a2f93348ae990d7d7b1c2051f8fa7d"
        package = "esqcandyosintcandy==1.61"
        behavior = "downloader_dropper"
    strings:
        $code0 = "cQB1AGUAcwB0ACAALQBVAHIAaQAgACIAaAB0AHQAcABzADoA" ascii
        $near0 = "subprocess.Popen('powershell -WindowStyle Hidden -EncodedCommand" ascii
        $near1 = "except: pass" ascii
        $near2 = "if not os.path.exists('tahg'):" ascii
        $near3 = "name = 'esqcandyosintcandy'," ascii
        $near4 = "packages = ['modlib']," ascii
        $near5 = "version = '1.22'," ascii
        $near6 = "description = 'A library for creating a terminal user interface'" ascii
    condition:
        filesize < 2MB and (any of ($code*) or 5 of ($near*))
}
