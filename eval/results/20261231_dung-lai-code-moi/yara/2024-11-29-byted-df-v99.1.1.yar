rule CMP198_PyPI_dependency_confusion_beacon
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "2ce21b82f0c86471503ca4fb1c6a678d6ed4722fa75596ee409bd3400e0ac1ee"
        package = "byted-df==99.1.1"
        behavior = "dependency_confusion_beacon"
    strings:
        $code0 = "url = base64.b64decode(f'{u1}{u2}').decode('utf-8') + f'?h={host" ascii
        $near0 = "url = base64.b64decode(f'{u1}{u2}').decode('utf-8') + f'?h={host" ascii
        $near1 = "u2 = 'ZmRmY2NlNi4wd24uc2g='" ascii
        $near2 = "u1 = 'aHR0cHM6Ly82'" ascii
        $near3 = "response = urllib.request.urlopen(url, context=ssl_context)" ascii
        $near4 = "hostname = socket.gethostname()" ascii
        $near5 = "content = response.read()" ascii
        $near6 = "print(content.decode('utf-8'))" ascii
        $near7 = "ssl_context = ssl._create_unverified_context()" ascii
    condition:
        filesize < 2MB and (any of ($code*) or 6 of ($near*))
}
