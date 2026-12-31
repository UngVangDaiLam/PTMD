rule CMP198_PyPI_stealer
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "771f31fec66c090e20293902d867c6c7898517f912cd1908845204d98ba0340a"
        package = "aiolrucache==0.3.0"
        behavior = "stealer"
    strings:
        $ioc0 = "DA_CHE_TOKEN_DISCORD_1" ascii wide nocase
        $ioc0_b64 = "DA_CHE_TOKEN_DISCORD_1" base64
        $near0 = "code = marshal.loads(lzma.decompress(compressed))" ascii
        $near1 = "compressed = base64.z85decode(code_bytes)" ascii
        $near2 = "module.__file__ = \"pyhelper/\" + mod_name + \".py\"" ascii
        $near3 = "raise ImportError(\"No bytecode for \" + module.__name__)" ascii
        $near4 = "if not hasattr(module, \"__path__\"):" ascii
        $near5 = "if code_bytes is None:" ascii
        $near6 = "module.__path__ = [\"pyhelper/\" + mod_name]" ascii
        $near7 = "code_bytes = BYTECODE.get(mod_name)" ascii
        $near8 = "exec(code, module.__dict__)" ascii
        $near9 = "mod_name = mod_name.replace(\"pyhelper.\", \"\", 1)" ascii
        $near10 = "module.__path__ = [\"pyhelper\"]" ascii
        $near11 = "DEPS = ['discord.py', 'psutil', 'Pillow', 'mss', 'pyperclip', 'p" ascii
        $near12 = "IMPORT_MAP = {'discord.py': 'discord', 'Pillow': 'PIL', 'portalo" ascii
        $near13 = "BYTECODE = {'fs': '@wP48s]XK9>gl[e0STwA761smBt8:J&6)!*Cu>h6Fhelc" ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or 10 of ($near*))
}
