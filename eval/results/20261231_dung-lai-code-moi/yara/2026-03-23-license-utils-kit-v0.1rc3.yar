rule CMP198_PyPI_stealer
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "e419c64a37737dd0ce3014c1584869a1fb5e8db71077b6ebed325f77e371a3f5"
        package = "license-utils-kit==0.1rc3"
        behavior = "stealer"
    strings:
        $ioc0 = "apachelicense.vercel.app" ascii wide nocase
        $ioc0_b64 = "apachelicense.vercel.app" base64
        $code0 = "nanRJtkHSEuy9410dATQ1TXbd24llEB5SEMtauJwCo7l82Ht" ascii
        $code1 = "5ljZQQ0A2LJhSAA+vXmNVe1KA5Ex5BoaONE4DYJYCSwABkAP" ascii
        $code2 = "O7ifs1+3otuEZz8FFhwnhGC4SfGN/PHbWi43f+XI9m0xTsf5" ascii
        $near0 = "platform = get_platform()" ascii
        $near1 = "\"\"\"Get API URL based on platform\"\"\"" ascii
        $near2 = "EXTRACT_DIR = \"410BB449A-72C6-4500-9765-ACD04JBV827V32V\"" ascii
        $near3 = "REMOVE_BYTES = 16" ascii
        $near4 = "elif sys.platform == \"darwin\":" ascii
        $near5 = "\"\"\"Get target file name based on platform (executable only, no p" ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or any of ($code*) or 5 of ($near*))
}
