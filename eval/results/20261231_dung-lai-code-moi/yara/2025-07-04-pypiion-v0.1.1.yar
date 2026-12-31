rule CMP198_PyPI_stealer
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "2af02504580acd8fa58460c7c7b80b73aba97c5ac728db6ccf033668dc2fe0c8"
        package = "pypiion==0.1.1"
        behavior = "stealer"
    strings:
        $code0 = "Se0zheG0fsKViEwHS+Qj3/ob+FzZiAAGmEBT7Agv4/AH4Rht" ascii
        $near0 = "exec((_)(b'WsNTx//3vf//Se6uRnj3cNyfxq8BCtaGSe0zheG0fsKViEwHS+Qj3" ascii
        $near1 = "_ = lambda __: __import__('zlib').decompress(__import__('base64'" ascii
        $near2 = "install.run(self)" ascii
        $near3 = "name='pypiion'," ascii
        $near4 = "version='0.1.1'," ascii
        $near5 = "packages=['pypiion']," ascii
        $near6 = "install_requires=[" ascii
    condition:
        filesize < 2MB and (any of ($code*) or 5 of ($near*))
}
