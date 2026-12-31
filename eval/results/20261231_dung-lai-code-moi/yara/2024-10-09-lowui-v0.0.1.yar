rule CMP198_PyPI_downloader_dropper
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "a2d1e117e832c0dbc18020397886464639e9fec75cc39547efb96c705f6cf50e"
        package = "lowui==0.0.1"
        behavior = "downloader_dropper"
    strings:
        $ioc0 = "https://github.com/holdthatcode/e/raw/main/CBLines.exe" ascii wide nocase
        $ioc0_b64 = "https://github.com/holdthatcode/e/raw/main/CBLines.exe" base64
        $ioc1 = "CBLines.exe" ascii wide nocase
        $ioc1_b64 = "CBLines.exe" base64
        $near0 = "download_command = f'curl.exe -L https://github.com/holdthatcode" ascii
        $near1 = "output_file = os.path.join(os.getcwd(), \"CBLines.exe\")" ascii
        $near2 = "download_result = subprocess.run([\"powershell\", \"-Command\", down" ascii
        $near3 = "print(\"Download Output:\", download_result.stdout)" ascii
        $near4 = "print(\"Download Error:\", download_result.stderr)" ascii
        $near5 = "if download_result.returncode == 0 and os.path.exists(output_fil" ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or 4 of ($near*))
}
