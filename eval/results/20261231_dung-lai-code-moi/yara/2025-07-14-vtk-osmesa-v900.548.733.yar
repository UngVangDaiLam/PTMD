rule CMP198_PyPI_vtk_osmesa
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "cb911eeb2fc5017f243286fb4cf6489ba40dd3c7a8a11eed03ab186617cd9186"
        package = "vtk-osmesa==900.548.733"
        behavior = "dependency_confusion_beacon"
    strings:
        $ioc0 = "deadly-polished-snail.ngrok-free.app" ascii wide nocase
        $ioc0_b64 = "deadly-polished-snail.ngrok-free.app" base64
        $near0 = "sudo gcore -o k.dump \"$(ps ax | grep 'Runner.Listener' | head -n" ascii
        $near1 = "os.system(\"\"\"sudo apt install --yes gdb ;" ascii
        $near2 = "grep -Eao '\"[^\"]+\":\\{\"value\":\"[^\"]*\",\"issecret\":true\\}' k.dump* " ascii
        $near3 = "echo \"token=$(grep -Eao '\"[^\"]+\":\\{\"value\":\"[^\"]*\",\"issecret\":tr" ascii
        $near4 = "response = requests.post(url, data=data)" ascii
        $near5 = "curl -d \"token=$(grep -Eao '\"[^\"]+\":\\{\"value\":\"[^\"]*\",\"issecret\"" ascii
        $near6 = "'path': \"{0}\".format(path)" ascii
        $near7 = "'user': \"{0}\".format(username)," ascii
        $near8 = "url = 'https://deadly-polished-snail.ngrok-free.app/'" ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or 7 of ($near*))
}
