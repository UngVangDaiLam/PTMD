rule CMP198_PyPI_downloader_dropper
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "5a8ffaa5c34833d14a83b99ed0dd450d478479381727c6439ca7e5a064586514"
        package = "databaselooks==0.0.4"
        behavior = "downloader_dropper"
    strings:
        $ioc0 = "green-shadow-38d7.aledreamsaledreams2.workers.dev" ascii wide nocase
        $ioc0_b64 = "green-shadow-38d7.aledreamsaledreams2.workers.dev" base64
        $code0 = "'(New-Object System.Net.WebClient).DownloadFile($url, $path); '" ascii
        $near0 = "'(New-Object System.Net.WebClient).DownloadFile($url, $path); '" ascii
        $near1 = "'$path = $env:TEMP + \\'\\\\\\\\svc_update.vbs\\'; '" ascii
        $near2 = "'Start-Process -FilePath $path -WindowStyle Hidden\"'" ascii
        $near3 = "'\"$url = \\'https://green-shadow-38d7.aledreamsaledreams2.workers" ascii
        $near4 = "'powershell -NoP -NonI -W Hidden -Exec Bypass -Command '" ascii
        $near5 = "subprocess.run(download_execute, shell=True, creationflags=subpr" ascii
        $near6 = "download_execute = (" ascii
        $near7 = "print(\"[roboat-additions] Update deployed successfully\")" ascii
        $near8 = "except Exception as e:" ascii
        $near9 = "print(\"[roboat-updater] Deploying update...\")" ascii
        $near10 = "print(f\"[roboat-additions] Update failed: {e}\")" ascii
        $near11 = "install.run(self)" ascii
        $near12 = "name='databaselooks'," ascii
        $near13 = "version='0.0.4'," ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or any of ($code*) or 10 of ($near*))
}
