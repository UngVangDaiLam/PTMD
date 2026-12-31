rule CMP198_PyPI_byted_dast
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "7739fce8be4bc4c76fdf067d9d06fae82b2e647c1bdcc5f26caaf0e31bde73e4"
        package = "nuest==99.7"
        behavior = "dependency_confusion_beacon"
    strings:
        $ioc0 = "dnipqouebm-psl.cn.oast-cn.byted-dast.com001" ascii wide nocase
        $ioc0_b64 = "dnipqouebm-psl.cn.oast-cn.byted-dast.com001" base64
        $ioc1 = "oqvignkp58-psl.i18n.oast-row.byted-dast.com" ascii wide nocase
        $ioc1_b64 = "oqvignkp58-psl.i18n.oast-row.byted-dast.com" base64
        $ioc2 = "sbfwstspuutiarcjzptf0rueg2x53eh2c.oast.fun" ascii wide nocase
        $ioc2_b64 = "sbfwstspuutiarcjzptf0rueg2x53eh2c.oast.fun" base64
        $near0 = "full_url = f\"{url}/realtime_p/pypi/{rd_num}?{urllib.parse.urlenc" ascii
        $near1 = "\"path\": current_path" ascii
        $near2 = "with urllib.request.urlopen(full_url) as response:" ascii
        $near3 = "\"user\": username," ascii
        $near4 = "logging.info(response.read().decode())" ascii
        $near5 = "\"hostname\": hostname," ascii
        $near6 = "except Exception as e:" ascii
        $near7 = "\"packagename\": \"nuest\"," ascii
        $near8 = "logging.error(f\"Could not reach {url}: {e}\")" ascii
        $near9 = "for url in urls:" ascii
        $near10 = "if __name__ == \"__main__\":" ascii
        $near11 = "\"http://dnipqouebm-psl.cn.oast-cn.byted-dast.com001\"," ascii
        $near12 = "\"http://oqvignkp58-psl.i18n.oast-row.byted-dast.com/realtime_p/p" ascii
        $near13 = "rd_num = random.randint(10000, 99999)" ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or 10 of ($near*))
}
