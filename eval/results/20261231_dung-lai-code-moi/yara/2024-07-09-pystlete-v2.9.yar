rule CMP198_PyPI_generic
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "feede09532d3bbc847f7b4ba1f6df85572052a1523cbe635397675929cc74b29"
        package = "pystlete==2.9"
        behavior = ""
    strings:
        $code0 = "TFi2WPyl7LrvEe2o7hUROVs17K0JwL9JC8AdBm1qUob95pwG" ascii
        $near0 = "packages=['pystyle']" ascii
        $near1 = "keywords=['cli', 'fade', 'colors', 'terminal', 'tui']," ascii
        $near2 = "long_description='Documentation: https://github.com/billythegoat" ascii
        $near3 = "description=\"by billythegoat356, loTus01 and BlueRed\"," ascii
        $near4 = "author_email=\"<billythegoat356@gmail.com>\"," ascii
        $near5 = "authors=[\"billythegoat356\", \"loTus01\", \"BlueRed\"]," ascii
        $near6 = "license='Eclipse Public License 2.0'," ascii
        $near7 = "version='2.9'," ascii
    condition:
        filesize < 2MB and (any of ($code*) or 6 of ($near*))
}
