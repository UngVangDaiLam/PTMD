rule CMP198_PyPI_realtek_dropper
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "03af7e45a7e2a22c1d193a4f49282b6ec89a61383a49b85e890a71c44b05c4f0"
        package = "pyaacv==0.1"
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
