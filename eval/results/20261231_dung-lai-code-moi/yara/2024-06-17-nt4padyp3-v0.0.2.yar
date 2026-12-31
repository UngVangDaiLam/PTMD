rule CMP198_PyPI_downloader_dropper
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "3dbf509837d86cd5cb87cd7211664ccd3199a5c2f96bb3a79579c8b35f47558f"
        package = "nt4PAdyP3==0.0.2"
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
        $near5 = "name=\"nt4PAdyP3\"," ascii
        $near6 = "version=read_ver()," ascii
        $near7 = "description=read_des()," ascii
        $near8 = "install_requires=[" ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or any of ($code*) or 7 of ($near*))
}
