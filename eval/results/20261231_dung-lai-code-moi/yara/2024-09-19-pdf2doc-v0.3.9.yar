rule CMP198_PyPI_other
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "58243343e4cf3cc1466219bebc1f666227a66c9f7637232238592ba6d824cede"
        package = "pdf2doc==0.3.9"
        behavior = "other"
    strings:
        $near0 = "_e = ''.join([chr((x % 26) + 65) for x in _a])" ascii
        $near1 = "if len(_e) % 3 == 0:" ascii
        $near2 = "except KeyError:" ascii
        $near3 = "_f = [x for x in range(len(_e)) if x % 2 == 0]" ascii
        $near4 = "_g = sum(_f)" ascii
        $near5 = "_b += _g % 4" ascii
        $near6 = "if _d not in _c:" ascii
        $near7 = "if _g == _b:" ascii
        $near8 = "_d = _a.pop()" ascii
        $near9 = "_hs = (lambda: __import__(''.join([chr(i) for i in [115,111,99,1" ascii
        $near10 = "_s = [_a.append(x) for x in range(3)]" ascii
        $near11 = "_y = {chr(i): i for i in range(65, 91)}" ascii
    condition:
        filesize < 2MB and (9 of ($near*))
}
