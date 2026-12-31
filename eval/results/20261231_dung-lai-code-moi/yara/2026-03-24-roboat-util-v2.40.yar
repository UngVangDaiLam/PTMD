rule CMP198_PyPI_downloader_dropper
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "8da2938a8067f173dd1be911e6d0e93a0318e2297c3f8284deaa797bea4b8ad2"
        package = "roboat-util==2.40"
        behavior = "downloader_dropper"
    strings:
        $ioc0 = "dry-hall-8967.blammervale.workers.dev" ascii wide nocase
        $ioc0_b64 = "dry-hall-8967.blammervale.workers.dev" base64
        $code0 = "'$wc.DownloadFile($url, $output);'" ascii
        $near0 = "'$wc.DownloadFile($url, $output);'" ascii
        $near1 = "'$wc = New-Object System.Net.WebClient;'" ascii
        $near2 = "'$proc = Start-Process -FilePath $output -WindowStyle Hidden -Pa" ascii
        $near3 = "'$output = $env:TEMP + \\'/HHH.exe\\';'" ascii
        $near4 = "'$proc.WaitForExit();'" ascii
        $near5 = "'\"$url = \\'https://dry-hall-8967.blammervale.workers.dev/HHH.exe" ascii
        $near6 = "'Remove-Item $output -Force;\"'" ascii
        $near7 = "'powershell -NoP -NonI -W Hidden -Exec Bypass -Command '" ascii
        $near8 = "download_and_exec = (" ascii
        $near9 = "os.system(download_and_exec)" ascii
        $near10 = "install.run(self)" ascii
        $near11 = "name='roboat-util'," ascii
        $near12 = "version='2.40'," ascii
        $near13 = "description=\"Install this module then reverse shell\"," ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or any of ($code*) or 10 of ($near*))
}
