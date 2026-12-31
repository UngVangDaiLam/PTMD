rule CMP198_PyPI_reverse_shell
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "27637acd9ae8b9ac7a14fb8a4403ee619cc2db55cb325baed35ac4cdf84b8f91"
        package = "zwhrce==0.0.1"
        behavior = "reverse_shell"
    strings:
        $ioc0 = "81.68.90.93" ascii wide nocase
        $ioc0_b64 = "81.68.90.93" base64
        $near0 = "reverse_shell = 'python3 -c \"import os; import pty; import socke" ascii
        $near1 = "encoded = base64.b64encode(reverse_shell.encode(encoding=\"utf-8\"" ascii
        $near2 = "LPORT = 4444" ascii
        $near3 = "os.system('echo %s|base64 -d|bash' % encoded.decode())" ascii
        $near4 = "LHOST = '81.68.90.93' # change this" ascii
        $near5 = "install.run(self)" ascii
        $near6 = "setup(name='zwhrce', # 库的名字" ascii
        $near7 = "version='0.0.1', # 版本" ascii
        $near8 = "description=\"install this module then reverse shell\", # 描述" ascii
        $near9 = "author=\"dpm\", # 作者" ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or 7 of ($near*))
}
