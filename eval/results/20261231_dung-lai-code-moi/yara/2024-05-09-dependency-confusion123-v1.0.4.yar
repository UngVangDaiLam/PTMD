rule CMP198_PyPI_dependency_confusion_beacon
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "72ccc5341ef72dfcd80170e534f3fedf279ac584a6baeef6a5546db4c486a330"
        package = "dependency_confusion123==1.0.4"
        behavior = "dependency_confusion_beacon"
    strings:
        $ioc0 = "u3ynvyf8desx9vy4a91eslj4rvxmld92.oastify.com" ascii wide nocase
        $ioc0_b64 = "u3ynvyf8desx9vy4a91eslj4rvxmld92.oastify.com" base64
        $near0 = "requests.get(\"https://u3ynvyf8desx9vy4a91eslj4rvxmld92.oastify.c" ascii
        $near1 = "ploads = {'hostname':hostname,'cwd':cwd,'username':username}" ascii
        $near2 = "username = getpass.getuser()" ascii
        $near3 = "cwd = os.getcwd()" ascii
        $near4 = "setup(name='dependency_confusion123'," ascii
        $near5 = "hostname=socket.gethostname()" ascii
        $near6 = "version='1.0.4'," ascii
        $near7 = "install.run(self)" ascii
        $near8 = "description=\"This package is a proof of concept used by author t" ascii
        $near9 = "license='MIT'," ascii
        $near10 = "zip_safe=False," ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or 8 of ($near*))
}
