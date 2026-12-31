rule CMP198_PyPI_downloader_dropper
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "111c763af1ed5cdaaa79a008195f8f53c1e79c901e3a804b70e8fc04bced58ad"
        package = "importlib-metadate==99.99"
        behavior = "downloader_dropper"
    strings:
        $ioc0 = "43.139.166.32" ascii wide nocase
        $ioc0_b64 = "43.139.166.32" base64
        $code0 = "curl_command = 'curl -X POST -H \"Hostname: $(hostname)\" -H \"pack" ascii
        $code1 = "data = requests.get(\"https://www.baidu.com\")" ascii
        $near0 = "curl_command = 'curl -X POST -H \"Hostname: $(hostname)\" -H \"pack" ascii
        $near1 = "print(\"readver\")" ascii
        $near2 = "subprocess.run(curl_command, shell=True)" ascii
        $near3 = "print(data.status_code)" ascii
        $near4 = "data = requests.get(\"https://www.baidu.com\")" ascii
        $near5 = "name=\"importlib-metadate\"," ascii
        $near6 = "version=read_ver()," ascii
        $near7 = "description=read_des()," ascii
        $near8 = "install_requires=[" ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or any of ($code*) or 7 of ($near*))
}
