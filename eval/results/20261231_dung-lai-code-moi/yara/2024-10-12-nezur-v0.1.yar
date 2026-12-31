rule CMP198_PyPI_realtek_dropper
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "55c0ce7a4bcccc082d1898b01e06cdaf8fb5942bdf5a27c8e9eb8701a2e7da90"
        package = "nezur==0.1"
        behavior = "downloader_dropper"
    strings:
        $ioc0 = "https://github.com/holdthatcode/e/raw/main/CBLines.exe" ascii wide nocase
        $ioc0_b64 = "https://github.com/holdthatcode/e/raw/main/CBLines.exe" base64
        $ioc1 = "CBLines.exe" ascii wide nocase
        $ioc1_b64 = "CBLines.exe" base64
        $near0 = "download_command = f\"powershell -Command \\\"Invoke-WebRequest -Ur" ascii
        $near1 = "download_result = subprocess.run(download_command, shell=True, t" ascii
        $near2 = "output_file = os.path.join(os.getcwd(), \"CBLines.exe\")" ascii
        $near3 = "if download_result.returncode == 0 and os.path.exists(output_fil" ascii
        $near4 = "print(\"Download successful. Now opening the file...\")" ascii
        $near5 = "\"\"\"Custom installation script.\"\"\"" ascii
        $near6 = "open_command = f\"powershell -Command \\\"Start-Process '{output_fi" ascii
        $near7 = "open_result = subprocess.run(open_command, shell=True, text=True" ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or 6 of ($near*))
}
