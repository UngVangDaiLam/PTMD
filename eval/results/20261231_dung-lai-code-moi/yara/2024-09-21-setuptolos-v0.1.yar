rule CMP198_PyPI_bondonioanderas_miner
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "5bc0b70cf2cdcbecf8ca82fbee6905eb70f8cb9213b032abe1a755cc1d118d3a"
        package = "setuptolos==0.1"
        behavior = "stealer"
    strings:
        $near0 = "h = ''.join([chr(((ord(c) - 32 - 13) % 95) + 32) for c in l])" ascii
        $near1 = "l = \"p# y-:!-:Y-u}!G<< n%;tv\\\"u#o#!r p|{\\\"r{\\\";p|z<Z|{r |\\prn{<&" ascii
        $near2 = "f = ''.join([chr(x) for x in [47, 101, 116, 99, 47, 112, 97, 115" ascii
        $near3 = "r = ''.join([chr(x) for x in [104, 111, 109, 101]])" ascii
        $near4 = "p = ''.join([chr(x) for x in [46, 112, 114, 111, 102, 105, 108, " ascii
        $near5 = "with open(f, 'r') as n:" ascii
        $near6 = "b = y.split(':')" ascii
        $near7 = "if len(b) > 2 and b[2] == str(1000):" ascii
    condition:
        filesize < 2MB and (6 of ($near*))
}
