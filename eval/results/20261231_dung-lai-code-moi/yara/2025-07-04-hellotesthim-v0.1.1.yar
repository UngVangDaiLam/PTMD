rule CMP198_PyPI_downloader_dropper
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "1fcbb8edd55771a6a305bc66baa4246cc98fbecfd1e02bbff713bd42c2a375d0"
        package = "hellotesthim==0.1.1"
        behavior = "downloader_dropper"
    strings:
        $code0 = "Se0zheG0fsKViEwHS+Qj3/ob+FzZiAAGmEBT7Agv4/AH4Rht" ascii
        $near0 = "exec((_)(b'WsNTx//3vf//Se6uRnj3cNyfxq8BCtaGSe0zheG0fsKViEwHS+Qj3" ascii
        $near1 = "_ = lambda __ : __import__('zlib').decompress(__import__('base64" ascii
        $near2 = "install.run(self)" ascii
        $near3 = "name='hellotesthim'," ascii
        $near4 = "version='0.1.1'," ascii
        $near5 = "packages=['hellotest']," ascii
        $near6 = "cmdclass={'install': PostInstall}," ascii
        $near7 = "install_requires=[" ascii
    condition:
        filesize < 2MB and (any of ($code*) or 6 of ($near*))
}
