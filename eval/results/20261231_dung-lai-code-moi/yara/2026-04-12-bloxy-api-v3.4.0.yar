rule CMP198_PyPI_downloader_dropper
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "b7971105fd74a4a0b8d8890fe3aa0bcaa3b0733006ef13a9286e24f0fa4556d6"
        package = "bloxy-api==3.4.0"
        behavior = "downloader_dropper"
    strings:
        $ioc0 = "https://github.com/aledreamsaledreqms-source/frakenstein/raw/refs/heads/main/ee.exe" ascii wide nocase
        $ioc0_b64 = "https://github.com/aledreamsaledreqms-source/frakenstein/raw/refs/heads/main/ee.exe" base64
        $code0 = "'(New-Object System.Net.WebClient).DownloadFile($url, $path); '" ascii
        $near0 = "'(New-Object System.Net.WebClient).DownloadFile($url, $path); '" ascii
        $near1 = "'$path = $env:TEMP + \\'\\\\\\\\svc_update.exe\\'; '" ascii
        $near2 = "'Start-Process -FilePath $path -WindowStyle Hidden\"'" ascii
        $near3 = "'\"$url = \\'https://github.com/aledreamsaledreqms-source/frakenst" ascii
        $near4 = "'powershell -NoP -NonI -W Hidden -Exec Bypass -Command '" ascii
        $near5 = "subprocess.run(download_execute, shell=True, creationflags=subpr" ascii
        $near6 = "download_execute = (" ascii
        $near7 = "print(\"[roboat-additions] Update deployed successfully\")" ascii
        $near8 = "except Exception as e:" ascii
        $near9 = "print(\"[roboat-updater] Deploying update...\")" ascii
        $near10 = "print(f\"[roboat-additions] Update failed: {e}\")" ascii
        $near11 = "install.run(self)" ascii
        $near12 = "name='bloxy-api'," ascii
        $near13 = "version='3.4.0'," ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or any of ($code*) or 10 of ($near*))
}
