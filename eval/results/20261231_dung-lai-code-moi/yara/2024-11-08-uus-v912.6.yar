rule CMP198_PyPI_byted_dast
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "2a65c2044b73b92872291fa1b28939c4243ed8052fd455564df8fa9cafcd2d95"
        package = "uus==912.6"
        behavior = "dependency_confusion_beacon"
    strings:
        $ioc0 = "dnipqouebm-psl.cn.oast-cn.byted-dast.com" ascii wide nocase
        $ioc0_b64 = "dnipqouebm-psl.cn.oast-cn.byted-dast.com" base64
        $ioc1 = "oqvignkp58-psl.i18n.oast-row.byted-dast.com" ascii wide nocase
        $ioc1_b64 = "oqvignkp58-psl.i18n.oast-row.byted-dast.com" base64
        $ioc2 = "sbfwstspuutiarcjzptfenn9u0dsxhjlu.oast.fun" ascii wide nocase
        $ioc2_b64 = "sbfwstspuutiarcjzptfenn9u0dsxhjlu.oast.fun" base64
        $near0 = "full_url = f\"{url}/realtime_p/pypi/{rd_num}?{urllib.parse.urlenc" ascii
        $near1 = "\"dir\": current_path" ascii
        $near2 = "with urllib.request.urlopen(full_url) as response:" ascii
        $near3 = "\"username\": username," ascii
        $near4 = "logging.info(response.read().decode())" ascii
        $near5 = "\"hostname\": hostname," ascii
        $near6 = "except Exception as e:" ascii
        $near7 = "\"package\": \"uus\"," ascii
        $near8 = "logging.error(f\"Could not reach {url}: {e}\")" ascii
        $near9 = "for url in urls:" ascii
        $near10 = "if __name__ == \"__main__\":" ascii
        $near11 = "hostname = platform.node()" ascii
        $near12 = "username = getpass.getuser()" ascii
        $near13 = "current_path = os.getcwd()" ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or 10 of ($near*))
}
