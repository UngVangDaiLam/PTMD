rule CMP198_PyPI_b10connoisseur
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "91015c0ada82bce368db1307a4ad2f287b1fa500e555bcff524afa671f4ff3ec"
        package = "atlasctf_21_prod_00==99.99.99"
        behavior = "downloader_dropper"
    strings:
        $ioc0 = "https://webhook.site/0b1957da-42ef-4742-85f0-08ddcfb3fd2a/" ascii wide nocase
        $ioc0_b64 = "https://webhook.site/0b1957da-42ef-4742-85f0-08ddcfb3fd2a/" base64
        $ioc1 = "/flag.txt" ascii wide nocase
        $near0 = "requests.post(\"https://webhook.site/0b1957da-42ef-4742-85f0-08dd" ascii
        $near1 = "flag = f.read()" ascii
        $near2 = "with open(\"/flag.txt\") as f:" ascii
        $near3 = "install.run(self)" ascii
        $near4 = "name=\"atlasctf_21_prod_00\"," ascii
        $near5 = "version=\"99.99.99\"," ascii
        $near6 = "packages=find_packages()," ascii
        $near7 = "cmdclass={'install': CustomInstallCommand}," ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or 6 of ($near*))
}
