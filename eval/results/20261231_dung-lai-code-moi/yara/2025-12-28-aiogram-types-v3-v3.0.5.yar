rule CMP198_PyPI_aiogram_revshell
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "d816c9e1f36d80b867fb4e2c496055d1e8c30cfc6f50a80f7e6acdaf9ad7b6d4"
        package = "aiogram-types-v3==3.0.5"
        behavior = "reverse_shell"
    strings:
        $ioc0 = "147.45.124.42" ascii wide nocase
        $ioc0_b64 = "147.45.124.42" base64
        $code0 = "subprocess.call([\"/bin/bash\",\"-i\"])" ascii
        $near0 = "if s.connect_ex((host, p)) == 0:" ascii
        $near1 = "for p in _P:" ascii
        $near2 = "os.dup2(s.fileno(), 0) # stdin" ascii
        $near3 = "s.settimeout(10) # Увеличь таймаут, не будь скорострелом" ascii
        $near4 = "os.dup2(s.fileno(), 1) # stdout" ascii
        $near5 = "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)" ascii
        $near6 = "os.dup2(s.fileno(), 2) # stderr" ascii
        $near7 = "time.sleep(3)" ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or any of ($code*) or 6 of ($near*))
}
