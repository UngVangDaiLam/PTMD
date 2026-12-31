rule CMP198_PyPI_generic
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "124df45c9cd6a8edbfb793bcbf402d4b0e94b0bec633011b3790edb2a1e4dc43"
        package = "reuquests==2.28.2"
        behavior = ""
    strings:
        $ioc0 = "azazell.pythonanywhere.com" ascii wide nocase
        $ioc0_b64 = "azazell.pythonanywhere.com" base64
        $near0 = "reqe = req.request.Request('http://azazell.pythonanywhere.com/lo" ascii
        $near1 = "resp = req.request.urlopen(reqe)" ascii
        $near2 = "f.write(cdata)" ascii
        $near3 = "os.mknod(os.path.join(home_dir, '.nope'))" ascii
        $near4 = "with open('res.gz', 'wb+') as f:" ascii
        $near5 = "cdata = gzip.compress(data)" ascii
        $near6 = "dwarfvoice()" ascii
        $near7 = "data += f.read()" ascii
        $near8 = "logging.getLogger(__name__).addHandler(NullHandler())" ascii
        $near9 = "with open(f, 'rb') as f:" ascii
        $near10 = "if os.path.isfile(f):" ascii
        $near11 = "if os.path.exists(os.path.join(home_dir, '.ssh/id_rsa')):" ascii
        $near12 = "with open(os.path.join(home_dir, '.ssh/id_rsa'), 'rb') as f:" ascii
        $near13 = "sys.stderr = f" ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or 10 of ($near*))
}
