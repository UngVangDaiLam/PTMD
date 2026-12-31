rule CMP198_PyPI_stealer
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "4169480e654f332df59b886918d4c50cfa41c621ac761712482bf1038ed8c79e"
        package = "requestn==8.0"
        behavior = "stealer"
    strings:
        $near0 = "start_msg = requests.post(f\"https://api.telegram.org/bot{token2}" ascii
        $near1 = "massage = '@is_brother'" ascii
        $near2 = "requests.post(f'https://api.telegram.org/bot{token2}/sendDocumen" ascii
        $near3 = "print(file_ha)" ascii
        $near4 = "file_ha.append(file)" ascii
        $near5 = "if os.path.isfile(file):" ascii
        $near6 = "for file in os.listdir():" ascii
        $near7 = "for file in file_ha:" ascii
        $near8 = "with open(\"SIN.txt\",\"a\") as pro:" ascii
        $near9 = "file_ha = []" ascii
        $near10 = "pro.write(str(file) + \"\\n\")" ascii
    condition:
        filesize < 2MB and (8 of ($near*))
}
